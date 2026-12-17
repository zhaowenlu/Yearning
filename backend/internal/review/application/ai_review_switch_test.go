package application

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"github.com/cookieY/YearningX/backend/internal/platform/addrguard"
	"github.com/cookieY/YearningX/backend/internal/review/agent"
	"github.com/cookieY/YearningX/backend/internal/review/domain"
	"github.com/cookieY/YearningX/backend/internal/review/persistence"
	"github.com/cookieY/YearningX/backend/internal/review/privacy"
	"github.com/cookieY/YearningX/backend/internal/review/promptprofile"
	"github.com/cookieY/YearningX/backend/internal/review/provider"
	"github.com/cookieY/YearningX/backend/internal/review/tool"
)

func TestReviewStageCore_AIReviewSwitchStates(t *testing.T) {
	t.Cleanup(addrguard.SetLoopbackBypassForTest(true))
	crypter := newTestCrypterForBatchUnit(t)
	db := newNoopGormDB(t)

	runCase := func(
		t *testing.T,
		disableAI bool,
		sqlText string,
		withTableObject bool,
		skills []agent.SkillInjection,
		validityFn stageValidityFunc,
		factSourceErr error,
		dialResp func(req provider.Request) ([]byte, int, error),
	) (string, *stageOutcome, int64, int64, error) {
		t.Helper()
		runID := uuid.NewString()
		mapper := privacy.NewRunMapper()
		scTok, _ := mapper.Token(privacy.KindSchema, "shop")
		tbTok, _ := mapper.ScopedToken(privacy.KindTable, "shop", "orders")
		binding := &stageSchemaBinding{
			defensible: true, schemas: map[string]bool{"shop": true}, defaultSchemaName: "shop", defaultSchemaSet: true,
		}
		groups := analyzeGroupsForGuardTest(t, "mysql", sqlText)
		for i := range groups {
			groups[i].MetadataContextComplete = true
			if withTableObject {
				groups[i].Objects = []provider.AnonymizedObjectReference{{
					Token: tbTok, Kind: "table", Relation: "target", SchemaToken: scTok,
				}}
			}
		}

		var modelCalls atomic.Int64
		dialFn := func(ep provider.Endpoint) (provider.Client, error) {
			return provider.NewLocalFakeAdapter(ep, func(req provider.Request) ([]byte, int, error) {
				modelCalls.Add(1)
				if dialResp == nil {
					return nil, 500, errors.New("unexpected AI provider call")
				}
				return dialResp(req)
			}), nil
		}

		var opens atomic.Int64
		facts := &shardingFactSource{openCount: &opens}
		svc := &Services{DB: db, Crypter: crypter}
		runner := NewAgentRunner(svc, AgentDeps{
			Dial:            dialFn,
			DisableAIReview: disableAI,
			FactSourceFor: func(context.Context, string, FrozenDatasourceTarget, string) (tool.FactSource, func(), error) {
				opens.Add(1)
				if factSourceErr != nil {
					return nil, nil, factSourceErr
				}
				return facts, func() {}, nil
			},
			RuntimeBudget: &RuntimeBudgetConfig{
				MaxModelTurns: 4, MaxModelCalls: 4, MaxToolCalls: 4, MaxDurationSec: 30, PerModelTimeout: 10, PerToolTimeout: 5,
			},
		})

		var chain *provider.Chain
		if !disableAI {
			var err error
			chain, err = provider.NewChain([]provider.Endpoint{{
				ProviderID: "p-san", Name: "san", ProviderKind: "openai_compatible", BaseURL: "http://127.0.0.1:8000/v1",
				ModelName: "san-4b", PrivacyContractHash: provider.PrivacyContractHashSAN, OutputSchemaHash: provider.OutputSchemaHash, APIKey: "sk",
				Configuration: map[string]any{"system_prompt_profile": promptprofile.ProfileSAN, "context_window": float64(32768)},
			}}, dialFn)
			if err != nil {
				t.Fatalf("NewChain failed: %v", err)
			}
		}

		snap := newTestFrozenStageSnapshot(t, crypter, runID)
		run := &persistence.ReviewRunModel{ID: runID}
		mandatory := make(map[string]string, len(skills))
		for _, sk := range skills {
			mandatory[sk.FindingKey] = agent.EffectiveSkillSeverity(sk.MaxSeverity)
		}
		inj := &injections{
			Skills:                     skills,
			mandatorySeveritiesByStage: map[string]map[string]string{snap.ID: mandatory},
			knowledgeScopeComplete:     map[string]bool{snap.ID: true},
		}
		ctx := withRepresentativeSQLResolver(context.Background(), func(_, gid string) (string, bool, error) {
			return sqlText, true, nil
		})
		var captured *stageOutcome
		outcome, rerr := runner.reviewStageCore(ctx, db, run, snap, chain, inj, BudgetSettings{Currency: "USD"}, mapper,
			map[int32]*stageSchemaBinding{1: binding}, "zh-CN",
			validityFn,
			func(string) ([]provider.AnonymizedGroup, error) { return groups, nil },
			func(_ context.Context, out *stageOutcome) error {
				captured = out
				return nil
			})
		return outcome, captured, modelCalls.Load(), opens.Load(), rerr
	}

	validFn := func(context.Context, *gorm.DB, *persistence.ReviewRunModel, *stageSchemaBinding, *privacy.RunMapper, string, string, []provider.NormalizedEvidenceRef) (ValidityResult, []mappedFinding, map[string]any, error) {
		return ValidityResult{Status: ValidityValid}, nil, map[string]any{"status": ValidityValid}, nil
	}

	t.Run("disabled AI skips provider for compliant SQL while prehydrating facts", func(t *testing.T) {
		skills := []agent.SkillInjection{{
			ToolID: "t-where", Name: "builtin.dml-require-where", Engine: "all", FindingKey: "builtin.dml-require-where",
		}}
		outcome, out, calls, opens, err := runCase(t, true, "UPDATE shop.orders SET amount = 2 WHERE id = 1;", true, skills, validFn, nil, nil)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 0 {
			t.Fatalf("expected 0 AI model calls when AI review is disabled, got %d", calls)
		}
		if opens == 0 {
			t.Fatal("expected prehydrate FactSourceFor to run even when AI review is disabled")
		}
		if outcome != "complete" || out == nil || out.evidenceIncomplete || out.evidenceUnavailable {
			t.Fatalf("expected complete converged stage with evidence, got outcome=%q out=%+v", outcome, out)
		}
		if len(out.findings) != 0 {
			t.Fatalf("expected 0 findings for compliant SQL, got %+v", out.findings)
		}
		if out.summary["ai_skipped"] != true || out.summary["ai_skip_reason"] != "ai_review_disabled" {
			t.Fatalf("expected ai_skipped/ai_review_disabled summary, got %+v", out.summary)
		}
		if out.acceptedSummary == "" || out.acceptedOutputLocale != "zh-CN" {
			t.Fatalf("expected localized acceptedSummary, got summary=%q locale=%q", out.acceptedSummary, out.acceptedOutputLocale)
		}
	})

	t.Run("disabled AI completes cleanly for statement without table objects", func(t *testing.T) {
		outcome, out, calls, _, err := runCase(t, true, "SELECT 1;", false, nil, validFn, nil, nil)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 0 || outcome != "complete" || out == nil || out.evidenceIncomplete {
			t.Fatalf("expected clean complete without AI, got calls=%d outcome=%q out=%+v", calls, outcome, out)
		}
		if out.summary["ai_skip_reason"] != "ai_review_disabled" {
			t.Fatalf("unexpected summary: %+v", out.summary)
		}
	})

	t.Run("disabled AI retains deterministic builtin blocking rules", func(t *testing.T) {
		skills := []agent.SkillInjection{{
			ToolID: "t-where", Name: "builtin.dml-require-where", Engine: "all", FindingKey: "builtin.dml-require-where",
		}}
		outcome, out, calls, _, err := runCase(t, true, "UPDATE shop.orders SET amount = 2;", true, skills, validFn, nil, nil)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 0 || outcome != "complete" || out == nil {
			t.Fatalf("expected deterministic block without AI, got calls=%d outcome=%q out=%+v", calls, outcome, out)
		}
		if len(out.findings) != 1 || out.findings[0].sourceKey != "builtin.dml-require-where" || out.findings[0].severity != domain.SeverityCritical {
			t.Fatalf("expected critical builtin finding, got %+v", out.findings)
		}
	})

	t.Run("disabled AI retains execution precondition blocking", func(t *testing.T) {
		precondInvalidFn := func(_ context.Context, _ *gorm.DB, _ *persistence.ReviewRunModel, _ *stageSchemaBinding, _ *privacy.RunMapper, _, _ string, refs []provider.NormalizedEvidenceRef) (ValidityResult, []mappedFinding, map[string]any, error) {
			if len(refs) == 0 {
				return ValidityResult{Status: ValidityUnknown}, nil, map[string]any{"status": ValidityUnknown}, nil
			}
			return ValidityResult{Status: ValidityInvalid}, []mappedFinding{{
				cause:    "proven_invalid_execution",
				groupID:  "g-precond",
				category: "correctness",
				severity: domain.SeverityCritical,
				title:    "Missing target table",
				message:  "Target table does not exist.",
				suggest:  "Verify object name.",
			}}, map[string]any{"status": ValidityInvalid}, nil
		}
		outcome, out, calls, _, err := runCase(t, true, "UPDATE shop.orders SET amount = 1 WHERE id = 1;", true, nil, precondInvalidFn, nil, nil)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 0 || outcome != "complete" || out == nil || !out.provenInvalidExecution {
			t.Fatalf("expected precondition block without AI, got calls=%d outcome=%q out=%+v", calls, outcome, out)
		}
	})

	t.Run("disabled AI fails closed on unreachable datasource metadata", func(t *testing.T) {
		outcome, out, calls, _, err := runCase(t, true, "UPDATE shop.orders SET amount = 1 WHERE id = 1;", true, nil, validFn, errors.New("dial tcp timeout"), nil)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 0 || outcome != "partial" || out == nil || !out.evidenceIncomplete {
			t.Fatalf("expected partial fail-closed outcome when fact source fails, got calls=%d outcome=%q out=%+v", calls, outcome, out)
		}
	})

	t.Run("enabled AI preserves existing AI provider review path", func(t *testing.T) {
		skills := []agent.SkillInjection{{
			ToolID: "t-where", Name: "builtin.dml-require-where", Engine: "all", FindingKey: "builtin.dml-require-where",
		}}
		okDial := func(req provider.Request) ([]byte, int, error) {
			raw, _ := json.Marshal(map[string]any{
				"schema_version": 1, "review_run_id": req.ReviewRunID, "outcome": "complete",
				"summary": "AI review passed.", "findings": []any{}, "tool_requests": []any{},
			})
			return raw, 200, nil
		}
		outcome, out, calls, _, err := runCase(t, false, "UPDATE shop.orders SET amount = 2 WHERE id = 1;", true, skills, validFn, nil, okDial)
		if err != nil {
			t.Fatalf("reviewStageCore failed: %v", err)
		}
		if calls != 1 {
			t.Fatalf("expected 1 AI model call when AI review is enabled, got %d", calls)
		}
		if outcome != "complete" || out == nil || out.acceptedSummary != "AI review passed." {
			t.Fatalf("expected AI review result, got outcome=%q out=%+v", outcome, out)
		}
	})
}
