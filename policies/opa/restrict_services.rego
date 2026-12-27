package security

deny_unrestricted_service[msg] {
    input.kind == "Service"
    input.spec.type == "LoadBalancer"
    not input.metadata.annotations
    msg := "LoadBalancer service without any annotations"
}

deny_unrestricted_service[msg] {
    input.kind == "Service"
    input.spec.type == "LoadBalancer"
    not input.metadata.annotations["network-policy"]
    msg := "LoadBalancer service missing network-policy annotation"
}

deny_loadbalancer_public[msg] {
    input.kind == "Service"
    input.spec.type == "LoadBalancer"
    not input.spec.loadBalancerSourceRanges
    msg := "LoadBalancer service without source IP ranges"
}
