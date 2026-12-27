package security

deny_secrets_in_configmaps[msg] {
    input.kind == "ConfigMap"
    data := input.data
    v := data[_]
    lower(v) == v && contains(lower(v), "password")
    msg := sprintf("Secret found in ConfigMap: %v", [data])
}

deny_secrets_in_configmaps[msg] {
    input.kind == "ConfigMap"
    data := input.data
    k := data._
    lower(k) == lower("password") || lower(k) == lower("secret") || lower(k) == lower("api_key")
    msg := sprintf("Secret key %v found in ConfigMap", [k])
}
