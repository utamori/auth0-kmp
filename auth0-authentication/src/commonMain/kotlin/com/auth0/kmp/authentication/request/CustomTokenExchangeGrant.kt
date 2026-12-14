package com.auth0.kmp.authentication.request

import com.auth0.kmp.core.annotation.InternalAuth0Api
import com.auth0.kmp.core.token.TokenGrant
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

@OptIn(InternalAuth0Api::class)
internal class CustomTokenExchangeGrant(
    subjectTokenType: String,
    subjectToken: String,
    clientId: String,
    audience: String?,
    scope: String?,
    extraParameters: Map<String, String>,
) : TokenGrant {
    override val parameters: JsonObject = buildJsonObject {
        extraParameters.forEach { (key, value) ->
            if (key !in reservedParameters) put(key, value)
        }
        put("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
        put("client_id", clientId)
        put("subject_token_type", subjectTokenType)
        put("subject_token", subjectToken)
        audience?.let { put("audience", it) }
        scope?.let { put("scope", it) }
    }

    private companion object {
        val reservedParameters = setOf(
            "grant_type", "client_id", "client_secret", "subject_token_type", "subject_token",
            "audience", "scope",
        )
    }
}
