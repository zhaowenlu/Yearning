//go:build integration

package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/cookieY/YearningX/backend/internal/authorization/auditlog"
	"github.com/cookieY/YearningX/backend/internal/identity"
	"github.com/cookieY/YearningX/backend/internal/platform/testkit"
	"github.com/cookieY/YearningX/backend/internal/review/application"
	"github.com/cookieY/YearningX/backend/internal/review/provider"
	"github.com/cookieY/YearningX/backend/internal/review/tool"
	"github.com/cookieY/YearningX/backend/internal/workflow"
)

type aiSwitchFacts struct {
	b9FakeFacts
}

func (f *aiSwitchFacts) TableMetadata(_ context.Context, schema, table string) (map[string]any, error) {
	if strings.EqualFold(table, "missing_tbl") {
		return map[string]any{
			"schema": schema, "table": table, "existence": "absent",
			"column_count": 0, "returned_column_count": 0,
			"columns":           []map[string]any{},
			"metadata_complete": true, "truncated": false, "estimate": false,
		}, nil
	}
	return map[string]any{
		"schema": schema, "table": table, "existence": "present",
		"column_count": 2, "returned_column_count": 2,
		"columns": []map[string]any{
			{"column_name": "id", "ordinal": 1, "type_class": "integer", "type_status": "observed"},
			{"column_name": "amount", "ordinal": 2, "type_class": "integer", "type_status": "observed"},
		},
		"metadata_complete": true, "truncated": false, "estimate": false,
	}, nil
}

func (f *aiSwitchFacts) TableStatistics(_ context.Context, schema, table string) (map[string]any, error) {
	if strings.EqualFold(table, "missing_tbl") {
		return map[string]any{
			"schema": schema, "table": table, "existence": "absent",
			"column_count": 0, "metadata_complete": true, "truncated": false, "estimate": true,
		}, nil
	}
	return map[string]any{
		"schema": schema, "table": table, "existence": "present",
		"column_count": 2, "estimated_rows": 9, "row_estimate_status": "observed",
		"metadata_complete": true, "truncated": false, "estimate": true,
	}, nil
}

func (f *aiSwitchFacts) IndexMetadata(_ context.Context, schema, table string) (map[string]any, error) {
	if strings.EqualFold(table, "missing_tbl") {
		return map[string]any{
			"schema": schema, "table": table, "existence": "absent",
			"indexes": []map[string]any{}, "metadata_complete": true, "truncated": false,
		}, nil
	}
	return map[string]any{
		"schema": schema, "table": table, "existence": "present",
		"indexes":           []map[string]any{{"index_name": "PRIMARY"}},
		"metadata_complete": true, "truncated": false,
	}, nil
}

func newAISwitchIntegrationFixture(t *testing.T, disableAI bool, withProvider bool) *b9Fixture {
	t.Helper()
	db := testkit.OpenPG(t)
	truncateAll(t, db)
	reviewTables := []string{
		"evidence_raw_payloads", "evidence_facts", "review_finding_evidence", "review_findings",
		"stage_review_snapshots", "sql_statements", "sql_fingerprint_groups", "review_runs",
		"draft_sql_payloads", "idempotency_records",
	}
	if err := db.Exec("truncate table " + strings.Join(reviewTables, ", ") + " cascade").Error; err != nil {
		t.Fatalf("truncate review tables: %v", err)
	}
	crypter := testkit.NewCrypter(t)
	logger, _ := observedLogger()
	recorder, _ := auditlog.NewRecorder(db)
	sessions, err := identity.NewSessionStore(db, identity.DefaultSessionTTL)
	if err != nil {
		t.Fatal(err)
	}
	identitySvc, err := identity.NewService(db, sessions, crypter, recorder)
	if err != nil {
		t.Fatal(err)
	}
	workflowSvc, err := workflow.NewService(db, crypter, recorder)
	if err != nil {
		t.Fatal(err)
	}
	reviewSvc, err := application.NewServices(db, crypter, recorder, nil)
	if err != nil {
		t.Fatal(err)
	}
	installB9DatasourceIdentityProbe(t, reviewSvc)

	b6Deps := &B6Deps{Review: reviewSvc, Sessions: sessions, DB: db, DisableAIReview: disableAI}
	base := &b6Fixture{db: db, svc: reviewSvc, deps: b6Deps}
	b6Deps.agentOnce.Do(func() {
		deps := application.AgentDeps{
			DisableAIReview: disableAI,
			Dial: func(ep provider.Endpoint) (provider.Client, error) {
				return provider.NewLocalFakeAdapter(ep, func(req provider.Request) ([]byte, int, error) {
					respond := base.currentAgentDial()
					if respond == nil {
						return nil, 500, fmt.Errorf("agent dial must not be called")
					}
					return respond(req)
				}), nil
			},
			FactSourceFor: func(ctx context.Context, dsID string, target application.FrozenDatasourceTarget, purpose string) (tool.FactSource, func(), error) {
				if factsFor := base.currentAgentFacts(); factsFor != nil {
					return factsFor(ctx, dsID, target, purpose)
				}
				return &aiSwitchFacts{}, func() {}, nil
			},
		}
		b6Deps.agent = application.NewAgentRunner(reviewSvc, deps)
	})

	engine := NewServeRouter(ServeDeps{
		Logger:          logger,
		Readiness:       NewReadiness(logger),
		SessionStore:    sessions,
		SessionOption:   sessionOptionsB6(),
		DisableAIReview: disableAI,
		B3:              newB3DepsForB6(db, identitySvc, sessions, workflowSvc, crypter),
		B6:              b6Deps,
	})
	base.engine = engine
	base.admin = testClient{t: t, engine: engine, cookies: map[string]string{}}
	base.owner = testClient{t: t, engine: engine, cookies: map[string]string{}}
	base.intruder = testClient{t: t, engine: engine, cookies: map[string]string{}}
	base.ownerID = seedTestUserWithSession(t, db, sessions, &base.owner, "carol", "carol", "user", "carol-pass-123", false)
	seedTestUserWithSession(t, db, sessions, &base.admin, "admin", "Administrator", "admin", "b6-admin-pass-1", true)
	seedTestUserWithSession(t, db, sessions, &base.intruder, "mallory", "mallory", "user", "mallory-pass-123", false)

	fx := &b9Fixture{b6Fixture: base}
	fx.reviewer1 = testClient{t: t, engine: engine, cookies: map[string]string{}}
	fx.executor = testClient{t: t, engine: engine, cookies: map[string]string{}}
	fx.reviewer1ID = seedTestUserWithSession(t, db, sessions, &fx.reviewer1, "rev1", "rev1", "user", "rev1-pass-123", false)
	fx.executorID = seedTestUserWithSession(t, db, sessions, &fx.executor, "exec1", "exec1", "user", "exec1-pass-123", false)

	if withProvider {
		fx.b6EnableProvider(t)
	}

	toolRow, err := fx.svc.CreatePromptTool(context.Background(), fx.ownerID, "builtin.dml-require-where", "enabled",
		application.PromptToolDefinition{
			KnowledgeText: "UPDATE and DELETE statements must include a WHERE clause.",
			MaxSeverity:   "critical",
			Version:       1,
		})
	if err != nil {
		t.Fatalf("create prompt tool: %v", err)
	}
	if err := fx.db.Exec(`update prompt_tools set finding_key = 'builtin.dml-require-where' where id = ?`, toolRow.ID).Error; err != nil {
		t.Fatalf("set finding_key: %v", err)
	}
	rsView, err := fx.svc.CreateRuleSet(context.Background(), fx.ownerID, "switch-rules", true, []byte("{}"), []string{toolRow.ID})
	if err != nil {
		t.Fatalf("create rule set: %v", err)
	}
	fx.lastRuleSet = rsView.ID
	fx.lastDsID = fx.b6CreateDatasource(t, "switch-ds")
	fx.lastFlowID = fx.b9CreateFlow(t, "switch-flow", []map[string]any{
		b9Stage(1, fx.lastDsID, [][]string{{fx.reviewer1ID}}, []string{fx.executorID}),
	})
	fx.b9CreateGrant(t, fx.ownerID, fx.lastFlowID)
	return fx
}

func startSkillPrecheck(t *testing.T, client testClient, flowID, sql string) (int, map[string]any, string) {
	t.Helper()
	return client.doWithHeaders("POST", "/api/v4/review-runs", map[string]any{
		"flow_id": flowID,
		"sql":     sql,
	}, map[string]string{
		"Idempotency-Key": "skill-precheck-" + uuid.NewString()[:8],
		"X-CSRF-Token":    client.cookies["yearning_csrf"],
	})
}

func TestAIReviewSwitch_HTTPPrecheckAndSubmitFlow(t *testing.T) {
	t.Run("AI disabled without provider supports Skill precheck, run_id submit, non-AI checks, RBAC, and approval", func(t *testing.T) {
		fx := newAISwitchIntegrationFixture(t, true, false)
		var dialHits atomic.Int64
		fx.setAgentDial(func(provider.Request) ([]byte, int, error) {
			dialHits.Add(1)
			return nil, 500, fmt.Errorf("AI provider must not be invoked when disabled")
		})

		// 1. Compliant SQL passes precheck without any AI provider and submits via run_id (Skill flow).
		compliantSQL := "UPDATE orders SET amount = 10 WHERE id = 1;"
		code, body, raw := startSkillPrecheck(t, fx.owner, fx.lastFlowID, compliantSQL)
		if code != http.StatusOK || errCode(body) != 0 {
			t.Fatalf("start precheck failed: %d %s", code, raw)
		}
		runID := body["data"].(map[string]any)["run_id"].(string)
		runData := fx.b9WaitRunTerminal(t, runID)
		if runData["state"] != "ready" {
			t.Fatalf("expected state=ready with AI disabled, got %v (failure=%v)", runData["state"], runData["failure_code"])
		}
		if gate := runData["gate"].(map[string]any); gate["passed"] != true {
			t.Fatalf("expected gate.passed=true, got %+v", gate)
		}
		if _, hasUsage := runData["usage"]; hasUsage {
			t.Fatalf("expected zero AI usage when AI is disabled, got %+v", runData["usage"])
		}
		if dialHits.Load() != 0 {
			t.Fatalf("expected 0 AI dial hits, got %d", dialHits.Load())
		}

		// Direct submit with run_id (without draft_id, matching yearning_api.py submit-order).
		code, subBody, subRaw := fx.owner.doWithHeaders("POST", "/api/v4/change-orders", map[string]any{
			"flow_id":  fx.lastFlowID,
			"sql":      compliantSQL,
			"run_id":   runID,
			"metadata": map[string]any{"title": "skill-no-ai-order"},
		}, map[string]string{
			"Idempotency-Key": "skill-submit-" + uuid.NewString()[:8],
			"X-CSRF-Token":    fx.owner.cookies["yearning_csrf"],
		})
		if code != http.StatusOK || errCode(subBody) != 0 {
			t.Fatalf("submit order with run_id failed: %d %s", code, subRaw)
		}
		order := subBody["data"].(map[string]any)
		orderID := order["id"].(string)
		if order["state"] != "stage_approval_active" {
			t.Fatalf("expected stage_approval_active, got %v", order["state"])
		}

		// Submitter (owner) without approval role cannot approve; designated reviewer1 can approve.
		orderVer := int64(order["version"].(float64))
		c, b, r := fx.owner.doWithHeaders("POST", "/api/v4/change-orders/"+orderID+"/approval-decisions",
			map[string]any{"decision": "approve", "comment": "self-approve"},
			map[string]string{
				"If-Match":        fmt.Sprintf(`"%d"`, orderVer),
				"Idempotency-Key": "owner-approve-" + uuid.NewString()[:8],
				"X-CSRF-Token":    fx.owner.cookies["yearning_csrf"],
			})
		if c != http.StatusOK || errCode(b) == 0 {
			t.Fatalf("expected unprivileged submitter approval to be rejected, got %d %s", c, r)
		}

		c, b, r = fx.reviewer1.doWithHeaders("POST", "/api/v4/change-orders/"+orderID+"/approval-decisions",
			map[string]any{"decision": "approve", "comment": "LGTM"},
			map[string]string{
				"If-Match":        fmt.Sprintf(`"%d"`, orderVer),
				"Idempotency-Key": "rev1-approve-" + uuid.NewString()[:8],
				"X-CSRF-Token":    fx.reviewer1.cookies["yearning_csrf"],
			})
		if c != http.StatusOK || errCode(b) != 0 {
			t.Fatalf("reviewer1 approve failed: %d %s", c, r)
		}
		if b["data"].(map[string]any)["state"] != "stage_execution_pending" {
			t.Fatalf("expected stage_execution_pending after approval, got %v", b["data"].(map[string]any)["state"])
		}

		// 2. Permission check preserved: ungranted user cannot precheck.
		if c, b, r := startSkillPrecheck(t, fx.intruder, fx.lastFlowID, compliantSQL); c != http.StatusOK || errCode(b) != 2014 {
			t.Fatalf("expected FLOW_GRANT_REVOKED (2014) for ungranted user, got %d %s", c, r)
		}

		// 3. Syntax check preserved: malformed SQL rejected synchronously.
		if c, b, r := startSkillPrecheck(t, fx.owner, fx.lastFlowID, "UPDATE orders SET ;"); c != http.StatusOK || errCode(b) == 0 {
			t.Fatalf("expected syntax validation failure, got %d %s", c, r)
		}

		// 4. Deterministic built-in SQL rule preserved: UPDATE without WHERE blocks and rejects submit.
		badWhereSQL := "UPDATE orders SET amount = 10;"
		code, body, raw = startSkillPrecheck(t, fx.owner, fx.lastFlowID, badWhereSQL)
		if code != http.StatusOK || errCode(body) != 0 {
			t.Fatalf("start precheck for badWhereSQL failed: %d %s", code, raw)
		}
		badRunID := body["data"].(map[string]any)["run_id"].(string)
		badRun := fx.b9WaitRunTerminal(t, badRunID)
		if badRun["state"] != "blocked" {
			t.Fatalf("expected state=blocked for UPDATE without WHERE, got %v", badRun["state"])
		}
		c, b, r = fx.owner.doWithHeaders("POST", "/api/v4/change-orders", map[string]any{
			"flow_id": fx.lastFlowID, "sql": badWhereSQL, "run_id": badRunID, "metadata": map[string]any{"title": "should-block"},
		}, map[string]string{
			"Idempotency-Key": "block-submit-" + uuid.NewString()[:8],
			"X-CSRF-Token":    fx.owner.cookies["yearning_csrf"],
		})
		if c != http.StatusOK || errCode(b) != 2001 {
			t.Fatalf("expected blocked run submit rejection (2001), got %d %s", c, r)
		}

		// 5. Execution precondition check preserved: missing table blocks and rejects submit.
		missingTblSQL := "UPDATE missing_tbl SET amount = 10 WHERE id = 1;"
		code, body, raw = startSkillPrecheck(t, fx.owner, fx.lastFlowID, missingTblSQL)
		if code != http.StatusOK || errCode(body) != 0 {
			t.Fatalf("start precheck for missingTblSQL failed: %d %s", code, raw)
		}
		missingRunID := body["data"].(map[string]any)["run_id"].(string)
		missingRun := fx.b9WaitRunTerminal(t, missingRunID)
		if missingRun["state"] != "blocked" {
			t.Fatalf("expected state=blocked for missing table, got %v", missingRun["state"])
		}
	})

	t.Run("AI enabled without provider fails closed as existing behavior", func(t *testing.T) {
		fx := newAISwitchIntegrationFixture(t, false, false)
		code, body, raw := startSkillPrecheck(t, fx.owner, fx.lastFlowID, "UPDATE orders SET amount = 10 WHERE id = 1;")
		if code != http.StatusOK || errCode(body) != 0 {
			t.Fatalf("start precheck failed: %d %s", code, raw)
		}
		runID := body["data"].(map[string]any)["run_id"].(string)
		runData := fx.b9WaitRunTerminal(t, runID)
		if runData["state"] != "failed" || runData["failure_code"] != "provider_unavailable" {
			t.Fatalf("expected failed/provider_unavailable when AI enabled without provider, got state=%v failure=%v",
				runData["state"], runData["failure_code"])
		}
	})

	t.Run("AI enabled with provider invokes AI model and submits normally", func(t *testing.T) {
		fx := newAISwitchIntegrationFixture(t, false, true)
		fx.setAgentDial(fx.b9CleanDial())

		sqlText := "UPDATE orders SET amount = 10 WHERE id = 1;"
		code, body, raw := startSkillPrecheck(t, fx.owner, fx.lastFlowID, sqlText)
		if code != http.StatusOK || errCode(body) != 0 {
			t.Fatalf("start precheck failed: %d %s", code, raw)
		}
		runID := body["data"].(map[string]any)["run_id"].(string)
		runData := fx.b9WaitRunTerminal(t, runID)
		if runData["state"] != "ready" {
			t.Fatalf("expected state=ready with AI enabled, got %v (failure=%v)", runData["state"], runData["failure_code"])
		}
		if fx.dialCount.Load() == 0 {
			t.Fatal("expected AI provider to be invoked when AI review is enabled")
		}

		c, b, r := fx.owner.doWithHeaders("POST", "/api/v4/change-orders", map[string]any{
			"flow_id": fx.lastFlowID, "sql": sqlText, "run_id": runID, "metadata": map[string]any{"title": "skill-with-ai-order"},
		}, map[string]string{
			"Idempotency-Key": "ai-submit-" + uuid.NewString()[:8],
			"X-CSRF-Token":    fx.owner.cookies["yearning_csrf"],
		})
		if c != http.StatusOK || errCode(b) != 0 {
			t.Fatalf("submit order with AI enabled failed: %d %s", c, r)
		}
	})
}
