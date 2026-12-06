// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.model

import kotlinx.serialization.Serializable

/** The proxy settings configured by the user. */
@Serializable
data class ProxySettings(
    /** The type of the proxy: either [ProxyType.SOCKS5] or [ProxyType.HTTP]. */
    val type: String = ProxyType.HTTP,
    /** The hostname or IP address of the proxy. */
    val host: String = "",
    /** The TCP port of the proxy. */
    val port: Int = 0,
    /** The optional username used to authenticate with the proxy. */
    val username: String = "",
    /** The optional password used to authenticate with the proxy. */
    val password: String = "",
    /** Whether the proxy is used for the connections made by the app. */
    val enabled: Boolean = false,
    /** Whether the traffic carried by the Tailscale tunnel is also routed through the proxy. */
    val routeTailscaleTraffic: Boolean = false,
    /**
     * Whether the traffic of the device, that is the traffic of the other applications, is also
     * routed through the proxy.
     */
    val routeDeviceTraffic: Boolean = false,
)

/** The supported proxy types. */
object ProxyType {
  const val SOCKS5 = "socks5"
  const val HTTP = "http"
}

/** The state of the proxy, as reported by the app. */
@Serializable
data class ProxyStatus(
    /** Whether the proxy is enabled. */
    val enabled: Boolean = false,
    /** The type of the proxy. */
    val type: String = ProxyType.HTTP,
    /** The "host:port" address of the proxy. */
    val address: String = "",
    /** Whether the traffic of the Tailscale tunnel is routed through the proxy. */
    val routeTailscaleTraffic: Boolean = false,
    /** Whether the user asked for the traffic of the device to be routed through the proxy. */
    val routeDeviceTraffic: Boolean = false,
    /**
     * Whether the VPN currently routes the traffic of the device through the app. When it is false,
     * the traffic of the other applications of the device does not go through the proxy.
     */
    val deviceTrafficRouted: Boolean = false,
    /** The number of packets of the device that were forwarded through the proxy. */
    val interceptedPackets: Long = 0,
    /** The number of connections of the device that were forwarded through the proxy. */
    val connections: Long = 0,
    /** The number of connections of the device that could not be forwarded through the proxy. */
    val failedConnections: Long = 0,
    /** The last error that happened while the traffic of the device was proxied. */
    val lastError: String = "",
)
