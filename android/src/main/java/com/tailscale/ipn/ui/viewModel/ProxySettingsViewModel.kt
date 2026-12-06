// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.viewModel

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.tailscale.ipn.ui.dataSource.ProxySettingsDataSource
import com.tailscale.ipn.ui.model.ProxySettings
import com.tailscale.ipn.ui.model.ProxyStatus
import com.tailscale.ipn.ui.model.ProxyType
import com.tailscale.ipn.util.TSLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class ProxySettingsViewModelFactory(
    private val dataSource: ProxySettingsDataSource,
) : ViewModelProvider.Factory {
  @Suppress("UNCHECKED_CAST")
  override fun <T : ViewModel> create(modelClass: Class<T>): T {
    if (modelClass.isAssignableFrom(ProxySettingsViewModel::class.java)) {
      return ProxySettingsViewModel(dataSource) as T
    }
    throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
  }
}

/** The state of the proxy settings screen. */
data class ProxySettingsUiState(
    /** Whether the settings have been loaded from the app. */
    val loaded: Boolean = false,
    /** The type of the proxy. */
    val type: String = ProxyType.HTTP,
    /** The hostname or IP address of the proxy. */
    val host: String = "",
    /** The TCP port of the proxy, as typed by the user. */
    val port: String = "",
    /** The username used to authenticate with the proxy. */
    val username: String = "",
    /** The password used to authenticate with the proxy. */
    val password: String = "",
    /** Whether the proxy is used. */
    val enabled: Boolean = false,
    /** Whether the Tailscale traffic is routed through the proxy. */
    val routeTailscaleTraffic: Boolean = false,
    /** Whether the traffic of the device is routed through the proxy. */
    val routeDeviceTraffic: Boolean = false,
) {
  /** Whether the settings are complete enough to be saved. */
  val isValid: Boolean
    get() = !enabled || (host.isNotBlank() && port.toIntOrNull() != null)
}

class ProxySettingsViewModel(
    private val dataSource: ProxySettingsDataSource,
) : ViewModel() {
  private val TAG = "ProxySettingsViewModel"

  private val _uiState = MutableStateFlow(ProxySettingsUiState())
  val uiState: StateFlow<ProxySettingsUiState> = _uiState.asStateFlow()

  private val _errorMessage = MutableStateFlow<String?>(null)
  val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

  private val _statusMessage = MutableStateFlow<String?>(null)
  val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

  private val _isTesting = MutableStateFlow(false)
  val isTesting: StateFlow<Boolean> = _isTesting.asStateFlow()

  private val _status = MutableStateFlow<ProxyStatus?>(null)
  val status: StateFlow<ProxyStatus?> = _status.asStateFlow()

  init {
    dataSource.load(viewModelScope) { result ->
      result
          .onSuccess { settings -> _uiState.value = settings.toUiState() }
          .onFailure { TSLog.w(TAG, "Failed to fetch the proxy settings: $it") }
    }
    refreshStatus()
  }

  /** Refreshes the state of the proxy. */
  fun refreshStatus() {
    dataSource.status(viewModelScope) { result ->
      result
          .onSuccess { _status.value = it }
          .onFailure { TSLog.w(TAG, "Failed to fetch the proxy status: $it") }
    }
  }

  /** Converts the settings returned by the app into the state of the screen. */
  private fun ProxySettings.toUiState(): ProxySettingsUiState =
      ProxySettingsUiState(
          loaded = true,
          type = type.ifEmpty { ProxyType.HTTP },
          host = host,
          port = if (port > 0) port.toString() else "",
          username = username,
          password = password,
          enabled = enabled,
          routeTailscaleTraffic = routeTailscaleTraffic,
          routeDeviceTraffic = routeDeviceTraffic,
      )

  fun setType(type: String) {
    _uiState.update { it.copy(type = type) }
  }

  fun setHost(host: String) {
    _uiState.update { it.copy(host = host) }
  }

  fun setPort(port: String) {
    _uiState.update { it.copy(port = port.filter { c -> c.isDigit() }) }
  }

  fun setUsername(username: String) {
    _uiState.update { it.copy(username = username) }
  }

  fun setPassword(password: String) {
    _uiState.update { it.copy(password = password) }
  }

  fun setEnabled(enabled: Boolean) {
    _uiState.update { it.copy(enabled = enabled) }
  }

  fun setRouteTailscaleTraffic(route: Boolean) {
    _uiState.update { it.copy(routeTailscaleTraffic = route) }
  }

  fun setRouteDeviceTraffic(route: Boolean) {
    _uiState.update { it.copy(routeDeviceTraffic = route) }
  }

  /** Saves the settings in the app, calling the callback with the result. */
  fun save(callback: (Result<ProxySettings>) -> Unit) {
    val state = _uiState.value
    if (!state.isValid) {
      callback(Result.failure(Exception("the proxy settings are not valid")))
      return
    }
    val settings =
        ProxySettings(
            type = state.type,
            host = state.host.trim(),
            port = state.port.toIntOrNull() ?: 0,
            username = state.username,
            password = state.password,
            enabled = state.enabled,
            routeTailscaleTraffic = state.routeTailscaleTraffic,
            routeDeviceTraffic = state.routeDeviceTraffic,
        )
    dataSource.save(viewModelScope, settings) { result ->
      result
          .onSuccess {
            _uiState.value = it.toUiState()
            _statusMessage.value = "The proxy settings were saved."
            refreshStatus()
          }
          .onFailure {
            TSLog.w(TAG, "Failed to save the proxy settings: $it")
            _errorMessage.value = it.message
          }
      callback(result)
    }
  }

  /** Checks that the configured proxy can reach the Tailscale servers. */
  fun testConnection() {
    if (_uiState.value.enabled && !_uiState.value.isValid) {
      _errorMessage.value = "The proxy settings are not valid."
      return
    }
    _isTesting.value = true
    dataSource.test(viewModelScope) { result ->
      _isTesting.value = false
      result
          .onSuccess { _statusMessage.value = "The proxy works." }
          .onFailure {
            TSLog.w(TAG, "The proxy test failed: $it")
            _errorMessage.value = it.message
          }
    }
  }

  fun clearError() {
    _errorMessage.value = null
  }

  fun clearStatus() {
    _statusMessage.value = null
  }
}
