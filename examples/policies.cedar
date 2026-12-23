// Append to your policies.cedar, replacing `you`, `starter` and `dekopon-gatewayd` with your own
// principal, agent and gateway. Cedar decides who may call curl.get; broker.yaml sets its limits.
@id("starter-curl-get")
permit(
    principal == Dekopon::Principal::"you",
    action == Dekopon::Action::"curl.get",
    resource == Dekopon::Provider::"curl"
) when {
    context has via && context.via == "dekopon-gatewayd"
    && context has agent && context.agent == "starter"
};

// Only for a login listed under `pick`, which the caller names with a flag. A default login needs
// no statement here.
// @id("starter-curl-api-token")
// permit(
//     principal == Dekopon::Principal::"you",
//     action == Dekopon::Action::"secret.use",
//     resource == Dekopon::Secret::"drn:secret:api/token"
// ) when {
//     context has via && context.via == "dekopon-gatewayd"
//     && context has agent && context.agent == "starter"
//     && context.capability == "curl.get"
//     && context.provider == "curl"
//     && context.sink == "httpBearer"
// };
