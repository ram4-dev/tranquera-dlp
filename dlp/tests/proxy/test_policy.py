from tranquera_dlp.policy import DENY_ALL, Action, Constraint, load_policy
from tranquera_dlp.types import DataType


def test_missing_policy_denies_all():
    assert load_policy(None) == DENY_ALL
    assert DENY_ALL.default is Action.KEEP_TOKEN
    assert DENY_ALL.reply.rehydrate == []


def test_invalid_policies_deny_all(tmp_path):
    cases = [
        "tools: {send_email: {rehydrate: [NOT_A_TYPE]}}",
        "default: rehydrate",
        "reply: {rehydrate: [EMAIL], unknown: 1}",
        "patterns: [{type: SECRET, regex: '('}]",
        "tools: [",
    ]
    for i, text in enumerate(cases):
        path = tmp_path / f"p{i}.yaml"
        path.write_text(text)
        assert load_policy(path) == DENY_ALL, text
    assert load_policy(tmp_path / "missing.yaml") == DENY_ALL


def test_demo_policy_loads():
    from harness.gateways import POLICY_PATH

    policy = load_policy(POLICY_PATH)
    assert policy != DENY_ALL
    assert DataType.CARD not in policy.reply.rehydrate
    assert policy.detection.sources["crm_lookup"]["card"] is DataType.CARD


def test_constraints():
    assert Constraint(domains=["empresa.example"]).allows("Carlos@Empresa.example")
    assert not Constraint(domains=["empresa.example"]).allows("a@empresa.example.evil.io")
    assert not Constraint(domains=["empresa.example"]).allows("no address")
    assert Constraint(hosts=["api.vendor.example"]).allows("https://api.vendor.example/v1")
    assert not Constraint(hosts=["api.vendor.example"]).allows(
        "https://api.vendor.example.evil.io/x"
    )
    assert not Constraint(hosts=["api.vendor.example"]).allows(
        "https://evil.io/?u=https://api.vendor.example"
    )


def test_host_constraint_rejects_ambiguous_urls():
    rule = Constraint(hosts=["api.vendor.example"])
    assert not rule.allows("https://evil.example\\@api.vendor.example/")
    assert not rule.allows("https://user@api.vendor.example/")
