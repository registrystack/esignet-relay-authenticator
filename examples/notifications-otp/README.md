# Notifications package for sign-in codes

A Registry Notifications package for the relay's `notifications` verifier. It holds:

- an email template and an SMS template, each taking `code` and `minutes`
- the sender profiles `otp-email` and `otp-sms`
- an access profile that lets only the client `esignet-source` send only those
  two templates through those two sender profiles, with the `notifications:send` scope

Use the matching Registry Notifications tools from the repository root. Check
the project and preview both templates offline with the synthetic data below.

```sh
project=examples/notifications-otp
notificationsctl check "$project"
notificationsctl package "$project" --dry-run
for template in sign-in-code-email sign-in-code-sms; do
  notificationsctl preview "$template" 1 "$project" --locale en \
    --data "$project/templates/$template/1/sample.json"
done
```

The access profile's `requestsPerMinute`, `burst` and `maximumMessagesPerDay`
limit sign-in codes for the whole deployment, because the relay is one caller.
Once they are used up, nobody receives a code until the window passes, and the
relay reports each refused send to its operator signal. The numbers in the YAML
are placeholders. Size them for your peak sign-in rate (a sign-in can send more
than one code, since resends are allowed), and put a per-client rate limit in
front of eSignet so that one caller cannot use the whole allowance.

The `sms-gateway` provider scripts come from the Registry Notifications starter and
suit a generic JSON gateway. Replace them with scripts for your gateway, and
change the sender addresses, the client id and the limits to match your
deployment. In `runtime.yaml`, select the trusted issuer under
`authentication.oidc.issuers`. Its `allowedClients` must admit the relay client,
and its `audience` must match the access token issued for the relay's
`notifications.token_resource`. Use the service actor kind and grant only the
send scope for this resource.

See [configuration](../../docs/esignet-configuration.md) for the relay's
`notifications` block, which names these sender profiles and templates.
