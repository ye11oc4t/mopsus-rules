package mopsus.kubescape.agent_broad_token

import rego.v1

deny contains msg if {
    input.kind == "Pod"
    lower(input.metadata.labels["app.kubernetes.io/component"]) == "ai-agent"
    container := input.spec.containers[_]
    env := container.env[_]
    broad := {"RAILWAY_API_TOKEN", "RAILWAY_ACCOUNT_TOKEN", "CLOUDFLARE_GLOBAL_API_KEY", "AWS_SECRET_ACCESS_KEY"}
    broad[upper(env.name)]
    msg := sprintf("MOPSUS-KUBE-0001: Agent pod '%s' exposes broad token '%s'", [input.metadata.name, env.name])
}
