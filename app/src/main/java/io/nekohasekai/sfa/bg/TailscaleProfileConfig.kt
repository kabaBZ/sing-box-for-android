package io.nekohasekai.sfa.bg

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

internal object TailscaleProfileConfig {
    @OptIn(ExperimentalSerializationApi::class)
    private val json = Json {
        allowComments = true
        allowTrailingComma = true
    }

    fun endpointTag(profileId: Long) = "sfa-tailscale-$profileId"

    fun apply(content: String, profileId: Long, stateDirectory: String): String {
        val config = json.parseToJsonElement(content).jsonObject.toMutableMap()
        val endpointTag = endpointTag(profileId)
        val dnsTag = "$endpointTag-dns"
        val endpoints = config.array("endpoints")
        val outbounds = config.array("outbounds")
        val route = config.obj("route")
        val dns = config.obj("dns")
        val dnsServers = dns.array("servers")
        require((endpoints + outbounds).none { it.jsonObject["tag"] == JsonPrimitive(endpointTag) }) {
            "Tailscale endpoint tag already in use ($endpointTag)"
        }
        require(dnsServers.none { it.jsonObject["tag"] == JsonPrimitive(dnsTag) }) {
            "Tailscale DNS tag already in use ($dnsTag)"
        }

        val endpoint = buildJsonObject {
            put("type", "tailscale")
            put("tag", endpointTag)
            put("state_directory", stateDirectory)
        }
        config["endpoints"] = JsonArray(endpoints + endpoint)

        val routeRule = buildJsonObject {
            put("preferred_by", endpointTag)
            put("action", "route")
            put("outbound", endpointTag)
        }
        val routeRules = route.array("rules").toMutableList()
        // Keep initial sniffing and DNS interception in front of the Tailscale route.
        val initialActions = setOf("sniff", "hijack-dns", "resolve", "route-options")
        val firstRoutingRule = routeRules.indexOfFirst {
            (it.jsonObject["action"] as? JsonPrimitive)?.content !in initialActions
        }
        routeRules.add(if (firstRoutingRule >= 0) firstRoutingRule else routeRules.size, routeRule)
        route["rules"] = JsonArray(routeRules)
        config["route"] = JsonObject(route)

        val defaultServers = dnsServers.ifEmpty {
            // Without configured servers, the core normally supplies local DNS.
            listOf(
                buildJsonObject {
                    put("type", "local")
                    put("tag", "local")
                },
            )
        }
        val dnsServer = buildJsonObject {
            put("type", "tailscale")
            put("tag", dnsTag)
            put("endpoint", endpointTag)
        }
        val dnsRule = buildJsonObject {
            put("preferred_by", dnsTag)
            put("action", "route")
            put("server", dnsTag)
        }
        dns["servers"] = JsonArray(defaultServers + dnsServer)
        dns["rules"] = JsonArray(listOf(dnsRule) + dns.array("rules"))
        config["dns"] = JsonObject(dns)
        return JsonObject(config).toString()
    }

    private fun Map<String, JsonElement>.array(key: String) =
        get(key)?.takeUnless { it == JsonNull }?.jsonArray.orEmpty()

    private fun Map<String, JsonElement>.obj(key: String) =
        get(key)?.takeUnless { it == JsonNull }?.jsonObject.orEmpty().toMutableMap()
}
