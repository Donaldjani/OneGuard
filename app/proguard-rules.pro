# Keep VPN, TileService, data models, and security engines intact under R8
-keep class com.oneguard.netsec.vpn.** { *; }
-keep class com.oneguard.netsec.data.** { *; }
-keep class com.oneguard.netsec.security.** { *; }
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
