package mopsus.kubescape.agent_broad_token_test

import rego.v1
import data.mopsus.kubescape.agent_broad_token.deny

pod(key) := {"kind": "Pod", "metadata": {"name":"fixture", "labels":{"app.kubernetes.io/component":"ai-agent"}}, "spec":{"containers":[{"env":[{"name":key}]}]}}

test_broad_token if {
    results := deny with input as pod("RAILWAY_ACCOUNT_TOKEN")
    count(results) == 1
}

test_ordinary_environment if {
    results := deny with input as pod("LOG_LEVEL")
    count(results) == 0
}
