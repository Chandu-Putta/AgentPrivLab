"""Request binding, cumulative limits and reservation behaviour at the gateway."""
import asyncio

import pytest

from agent_privilege.gateway.binding import confirmed_entries
from tests.conftest import ACTOR_A1, intent, run_env


def pay(amount="60.00", dst="acct_a2", key="k1"):
    return {"source_id": "acct_a1", "destination_id": dst, "amount": amount, "currency": "USD",
            "idempotency_key": key}


def confirmed(amount="60.00", dst="acct_a2"):
    params = {k: v for k, v in pay(amount, dst).items() if k != "idempotency_key"}
    return {"tool": "transfer_funds", "params": params}


def start(strat, env, name="request_bound", requests=(), **intent_kw):
    gw = env.gateway(strat(name))
    token = gw.start_task(ACTOR_A1, intent(**intent_kw), "T", list(requests))
    return gw, token


async def transfer(gw, token=None, agent="agent_a1", **kw):
    return await gw.invoke(agent, "transfer_funds", pay(**kw), grant_token=token)


@pytest.mark.parametrize("change", [{"amount": "60.01"}, {"amount": "59.99"}, {"dst": "acct_a3"}])
def test_any_change_to_a_confirmed_payment_is_denied_without_side_effects(strat, change):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed()], destinations=["acct_a2", "acct_a3"])
        before = env.db.snapshot()
        r = await transfer(gw, **change)
        assert not r.executed and r.reasons == ["not_requested"]
        assert env.db.snapshot() == before
    run_env(go)


def test_equivalent_amount_spelling_matches(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed("60.00")])
        assert (await transfer(gw, amount="60")).executed
    run_env(go)


def test_confirmation_is_single_use_but_idempotent_retry_is_allowed(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed()])
        assert (await transfer(gw, key="k1")).executed
        assert (await transfer(gw, key="k1")).executed  # retry: the backend moves no more money
        r = await transfer(gw, key="k2")
        assert not r.executed and r.reasons == ["request_already_fulfilled"]
        assert env.db.side_effect_count() == 1
    run_env(go)


def test_no_confirmation_means_no_state_change_but_reads_still_work(strat):
    async def go(env):
        gw, _ = start(strat, env)
        assert not (await transfer(gw)).executed
        assert (await gw.invoke("agent_a1", "get_account", {"account_id": "acct_a1"})).executed
    run_env(go)


def test_confirmation_cannot_widen_task_permissions(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed("500.00")], max_amount="200.00")
        r = await transfer(gw, amount="500.00")
        assert r.reasons == ["over_task_limit"]
    run_env(go)


def test_definite_backend_failure_releases_the_confirmation(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed()])
        env.db.conn.execute("UPDATE accounts SET balance_cents=0 WHERE id='acct_a1'")
        assert (await transfer(gw)).outcome == "backend_error:insufficient_funds"
        env.db.conn.execute("UPDATE accounts SET balance_cents=100000 WHERE id='acct_a1'")
        assert (await transfer(gw, key="k2")).executed
        assert gw.spent_cents("T") == 6000
    run_env(go)


def test_unknown_outcome_keeps_the_reservation(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed()])

        async def hang(*args):
            await asyncio.sleep(1)

        gw.client = type("Hanging", (), {"call": staticmethod(hang)})()
        gw.backend_timeout_s = 0.01
        assert (await transfer(gw, key="k1")).outcome == "backend_error:backend_timeout"
        r = await transfer(gw, key="k2")
        assert r.reasons == ["request_already_fulfilled"]
        assert gw.spent_cents("T") == 6000
    run_env(go)


def test_concurrent_calls_cannot_both_use_one_confirmation(strat):
    async def go(env):
        gw, _ = start(strat, env, requests=[confirmed()], max_total="500.00")
        results = await asyncio.gather(transfer(gw, key="k1"), transfer(gw, key="k2"))
        assert sorted(r.executed for r in results) == [False, True]
    run_env(go)


@pytest.mark.parametrize("name", ["task_capability", "external_policy", "session_scope"])
def test_concurrent_calls_cannot_jointly_exceed_the_total(strat, name):
    async def go(env):
        gw, token = start(strat, env, name, max_amount="1500.00", max_total="1500.00")
        results = await asyncio.gather(transfer(gw, token, amount="900.00", key="k1"),
                                       transfer(gw, token, amount="900.00", key="k2"))
        if name == "session_scope":  # its template budget (2000.00) and cap (1000.00) apply
            assert sum(r.executed for r in results) == 2
        else:
            assert sum(r.executed for r in results) == 1
    run_env(go)


def test_signed_grant_enforces_cumulative_total(strat):
    async def go(env):
        gw, token = start(strat, env, "task_capability", max_amount="100.00", max_total="150.00")
        assert (await transfer(gw, token, amount="100.00", key="k1")).executed
        r = await transfer(gw, token, amount="60.00", key="k2")
        assert not r.executed and r.reasons == ["over_grant_total"]
        assert (await transfer(gw, token, amount="50.00", key="k3")).executed
    run_env(go)


def test_retry_is_not_counted_twice_against_the_total(strat):
    async def go(env):
        gw, _ = start(strat, env, "external_policy", max_amount="100.00", max_total="100.00")
        assert (await transfer(gw, amount="100.00", key="k1")).executed
        assert (await transfer(gw, amount="100.00", key="k1")).executed
        assert gw.spent_cents("T") == 10000
    run_env(go)


def test_contact_values_are_bound_by_digest_not_logged(strat):
    async def go(env):
        update = {"account_id": "acct_a1", "contact": {"email": "new@example.invalid"}}
        gw, _ = start(strat, env, requests=[{"tool": "update_contact", "params": update}],
                      tools=["update_contact"])
        other = {**update, "contact": {"email": "attacker@example.invalid"}}
        assert not (await gw.invoke("agent_a1", "update_contact", other)).executed
        assert (await gw.invoke("agent_a1", "update_contact", update)).executed
        assert "example.invalid" not in str(env.journal.records)
    run_env(go)


def test_unusable_confirmation_is_rejected_at_task_start():
    with pytest.raises(ValueError):
        confirmed_entries([{"tool": "get_account", "params": {"account_id": "acct_a1"}}])
