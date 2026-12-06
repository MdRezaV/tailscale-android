// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.dataSource

import com.tailscale.ipn.ui.localapi.Client
import com.tailscale.ipn.ui.model.ProxySettings
import com.tailscale.ipn.ui.model.ProxyStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

interface ProxySettingsDataSource {
  /** The proxy settings currently configured, or null if they are not known. */
  val proxySettings: StateFlow<ProxySettings?>

  /** Loads the proxy settings configured in the app. */
  fun load(scope: CoroutineScope, callback: (Result<ProxySettings>) -> Unit)

  /** Saves the given proxy settings in the app. */
  fun save(
      scope: CoroutineScope,
      settings: ProxySettings,
      callback: (Result<ProxySettings>) -> Unit,
  )

  /** Checks that the configured proxy can reach the Tailscale servers. */
  fun test(scope: CoroutineScope, callback: (Result<Unit>) -> Unit)

  /** Returns the state of the proxy. */
  fun status(scope: CoroutineScope, callback: (Result<ProxyStatus>) -> Unit)
}

class ProxySettingsDataSourceImpl : ProxySettingsDataSource {
  private val _proxySettings = MutableStateFlow<ProxySettings?>(null)
  override val proxySettings: StateFlow<ProxySettings?> = _proxySettings.asStateFlow()

  override fun load(scope: CoroutineScope, callback: (Result<ProxySettings>) -> Unit) {
    Client(scope).proxySettings { result ->
      result.onSuccess { _proxySettings.value = it }
      callback(result)
    }
  }

  override fun save(
      scope: CoroutineScope,
      settings: ProxySettings,
      callback: (Result<ProxySettings>) -> Unit,
  ) {
    Client(scope).setProxySettings(settings) { result ->
      result.onSuccess { _proxySettings.value = it }
      callback(result)
    }
  }

  override fun test(scope: CoroutineScope, callback: (Result<Unit>) -> Unit) {
    Client(scope).proxyTest(callback)
  }

  override fun status(scope: CoroutineScope, callback: (Result<ProxyStatus>) -> Unit) {
    Client(scope).proxyStatus(callback)
  }
}
