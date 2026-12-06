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
