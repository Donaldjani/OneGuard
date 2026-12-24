package com.oneguard.netsec.security

/**
 * Generates clean self-hosted WireGuard private exit templates (no hardcoded keys or third-party servers)
 * plus a concise guide for true multi-link Wi-Fi + 5G bonding via OpenMPTCProuter / home VPS.
 */
object WireGuardBlueprint {

    fun generateClientConfig(
        serverEndpoint: String,
        clientAddress: String = "10.8.0.2/32",
        dnsIp: String = "9.9.9.9",
        mtu: Int = 1420
    ): String {
        val ep = serverEndpoint.trim().ifBlank { "YOUR_HOME_OR_VPS_IP:51820" }
        return """
            [Interface]
            PrivateKey = <GENERATE_ON_DEVICE_WITH_WIREGUARD_APP>
            Address = $clientAddress
            DNS = $dnsIp
            MTU = $mtu

            [Peer]
            PublicKey = <YOUR_SERVER_PUBLIC_KEY>
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = $ep
            PersistentKeepalive = 25
        """.trimIndent()
    }

    fun generateServerChecklist(): String = """
        True System-Wide Wi-Fi + 5G Bonding (Self-Hosted, Zero Data Sharing):
        1. Rent a low-cost VPS or use a home Raspberry Pi on your residential ISP.
        2. Option A (Private Residential Exit): Run WireGuard (`wg-quick`) on your home router/Pi and import the template above into the official WireGuard Android app.
        3. Option B (True Multi-Link Bonding): Deploy OpenMPTCProuter on a VPS + router to aggregate Wi-Fi + 5G/4G packets across one bonded tunnel (MPTCP).
        4. Note: OneGuard never routes traffic through third-party free/unknown proxies.
    """.trimIndent()
}
