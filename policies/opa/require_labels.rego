package compliance

deny_missing_labels[msg] {
    not input.metadata.labels.app
    msg := "Missing required label: app"
}

deny_missing_labels[msg] {
    not input.metadata.labels.env
    msg := "Missing required label: env"
}

deny_missing_labels[msg] {
    not input.metadata.labels.team
    msg := "Missing required label: team"
}

deny_missing_labels[msg] {
    not input.metadata.labels.owner
    msg := "Missing required label: owner"
}
