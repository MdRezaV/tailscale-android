// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package com.tailscale.ipn.ui.view

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.tailscale.ipn.R
import com.tailscale.ipn.ui.components.Header
import com.tailscale.ipn.ui.components.ListItemSwitch
import com.tailscale.ipn.ui.dataSource.ProxySettingsDataSource
import com.tailscale.ipn.ui.model.ProxyType
import com.tailscale.ipn.ui.theme.AppTheme
import com.tailscale.ipn.ui.theme.listItem
import com.tailscale.ipn.ui.util.AndroidTVUtil
import com.tailscale.ipn.ui.util.Lists
import com.tailscale.ipn.ui.viewModel.ProxySettingsUiState
import com.tailscale.ipn.ui.viewModel.ProxySettingsViewModel
import com.tailscale.ipn.ui.viewModel.ProxySettingsViewModelFactory

@Composable
fun ProxySettingsView(
    backToSettings: () -> Unit,
    dataSource: ProxySettingsDataSource,
) {
  val factory = remember(dataSource) { ProxySettingsViewModelFactory(dataSource) }
  val proxySettingsViewModel: ProxySettingsViewModel = viewModel(factory = factory)
  val state by proxySettingsViewModel.uiState.collectAsStateWithLifecycle()
  val errorMessage by proxySettingsViewModel.errorMessage.collectAsStateWithLifecycle()
  val statusMessage by proxySettingsViewModel.statusMessage.collectAsStateWithLifecycle()
  val isTesting by proxySettingsViewModel.isTesting.collectAsStateWithLifecycle()

  ProxySettingsScreen(
      state = state,
      isTesting = isTesting,
      onTypeChange = proxySettingsViewModel::setType,
      onHostChange = proxySettingsViewModel::setHost,
      onPortChange = proxySettingsViewModel::setPort,
      onUsernameChange = proxySettingsViewModel::setUsername,
      onPasswordChange = proxySettingsViewModel::setPassword,
      onEnabledChange = proxySettingsViewModel::setEnabled,
      onRouteTailscaleTrafficChange = proxySettingsViewModel::setRouteTailscaleTraffic,
      onRouteDeviceTrafficChange = proxySettingsViewModel::setRouteDeviceTraffic,
      onSave = { proxySettingsViewModel.save {} },
      onTest = { proxySettingsViewModel.testConnection() },
      backToSettings = backToSettings,
      isTv = AndroidTVUtil.isAndroidTV(),
  )

  errorMessage?.let {
    AlertDialog(
        onDismissRequest = { proxySettingsViewModel.clearError() },
        title = { Text(stringResource(R.string.proxy_settings)) },
        text = { Text(it) },
        confirmButton = {
          TextButton(onClick = { proxySettingsViewModel.clearError() }) {
            Text(stringResource(R.string.ok))
          }
        },
    )
  }

  statusMessage?.let {
    AlertDialog(
        onDismissRequest = { proxySettingsViewModel.clearStatus() },
        title = { Text(stringResource(R.string.proxy_settings)) },
        text = { Text(it) },
        confirmButton = {
          TextButton(onClick = { proxySettingsViewModel.clearStatus() }) {
            Text(stringResource(R.string.ok))
          }
        },
    )
  }
}

@Composable
private fun ProxySettingsScreen(
    state: ProxySettingsUiState,
    isTesting: Boolean,
    onTypeChange: (String) -> Unit,
    onHostChange: (String) -> Unit,
    onPortChange: (String) -> Unit,
    onUsernameChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onEnabledChange: (Boolean) -> Unit,
    onRouteTailscaleTrafficChange: (Boolean) -> Unit,
    onRouteDeviceTrafficChange: (Boolean) -> Unit,
    onSave: () -> Unit,
    onTest: () -> Unit,
    backToSettings: () -> Unit,
    isTv: Boolean,
) {
  var showTypeDialog by remember { mutableStateOf(false) }

  Scaffold(
      topBar = {
        Header(
            R.string.proxy_settings,
            onBack = backToSettings,
            isTv = isTv,
        )
      },
  ) { innerPadding ->
    Column(modifier = Modifier.padding(innerPadding).verticalScroll(rememberScrollState())) {
      ListItemSwitch(
          R.string.proxy_settings_enabled,
          subtitle = stringResource(R.string.proxy_settings_enabled_subtitle),
          isOn = state.enabled,
          onToggle = onEnabledChange,
      )

      if (state.enabled) {
        Lists.ItemDivider()
        ListItem(
            modifier = Modifier.clickable { showTypeDialog = true },
            colors = MaterialTheme.colorScheme.listItem,
            headlineContent = {
              Text(
                  stringResource(R.string.proxy_settings_type),
                  style = MaterialTheme.typography.bodyMedium,
              )
            },
            supportingContent = {
              Text(
                  stringResource(
                      if (state.type == ProxyType.SOCKS5) R.string.proxy_type_socks5
                      else R.string.proxy_type_http
                  ),
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            },
        )

        Lists.ItemDivider()
        ProxyTextField(
            label = stringResource(R.string.proxy_settings_host),
            value = state.host,
            onValueChange = onHostChange,
            keyboardType = KeyboardType.Uri,
        )

        Lists.ItemDivider()
        ProxyTextField(
            label = stringResource(R.string.proxy_settings_port),
            value = state.port,
            onValueChange = onPortChange,
            keyboardType = KeyboardType.Number,
        )

        Lists.ItemDivider()
        ProxyTextField(
            label = stringResource(R.string.proxy_settings_username),
            value = state.username,
            onValueChange = onUsernameChange,
        )

        Lists.ItemDivider()
        ProxyTextField(
            label = stringResource(R.string.proxy_settings_password),
            value = state.password,
            onValueChange = onPasswordChange,
            isPassword = true,
        )

        Lists.ItemDivider()
        ListItemSwitch(
            R.string.proxy_settings_route_tailscale_traffic,
            subtitle = stringResource(R.string.proxy_settings_route_tailscale_traffic_subtitle),
            isOn = state.routeTailscaleTraffic,
            onToggle = onRouteTailscaleTrafficChange,
        )

        Lists.ItemDivider()
        ListItemSwitch(
            R.string.proxy_settings_route_device_traffic,
            subtitle = stringResource(R.string.proxy_settings_route_device_traffic_subtitle),
            isOn = state.routeDeviceTraffic,
            onToggle = onRouteDeviceTrafficChange,
        )

        Lists.ItemDivider()
        ListItem(
            colors = MaterialTheme.colorScheme.listItem,
            headlineContent = {
              Text(
                  stringResource(R.string.proxy_settings_note),
                  style = MaterialTheme.typography.bodySmall,
                  color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            },
        )

        Lists.ItemDivider()
        ListItem(
            colors = MaterialTheme.colorScheme.listItem,
            headlineContent = {
              Button(
                  modifier = Modifier.fillMaxWidth(),
                  onClick = onSave,
                  enabled = state.isValid,
              ) {
                Text(stringResource(R.string.proxy_settings_save))
              }
            },
        )

        Lists.ItemDivider()
        ListItem(
            colors = MaterialTheme.colorScheme.listItem,
            headlineContent = {
              Button(
                  modifier = Modifier.fillMaxWidth(),
                  onClick = onTest,
                  enabled = !isTesting,
              ) {
                Text(stringResource(R.string.proxy_settings_test))
              }
            },
        )
      }
    }
  }

  if (showTypeDialog) {
    AlertDialog(
        onDismissRequest = { showTypeDialog = false },
        title = { Text(stringResource(R.string.proxy_settings_type)) },
        text = {
          Column {
            ProxyTypeOption(
                label = stringResource(R.string.proxy_type_socks5),
                selected = state.type == ProxyType.SOCKS5,
                onSelect = {
                  onTypeChange(ProxyType.SOCKS5)
                  showTypeDialog = false
                },
            )
            ProxyTypeOption(
                label = stringResource(R.string.proxy_type_http),
                selected = state.type == ProxyType.HTTP,
                onSelect = {
                  onTypeChange(ProxyType.HTTP)
                  showTypeDialog = false
                },
            )
          }
        },
        confirmButton = {
          TextButton(onClick = { showTypeDialog = false }) { Text(stringResource(R.string.cancel)) }
        },
    )
  }
}

@Composable
private fun ProxyTypeOption(label: String, selected: Boolean, onSelect: () -> Unit) {
  ListItem(
      modifier = Modifier.clickable { onSelect() },
      colors = MaterialTheme.colorScheme.listItem,
      headlineContent = { Text(label, style = MaterialTheme.typography.bodyMedium) },
      trailingContent = { RadioButton(selected = selected, onClick = { onSelect() }) },
  )
}

@Composable
private fun ProxyTextField(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    keyboardType: KeyboardType = KeyboardType.Text,
    isPassword: Boolean = false,
) {
  ListItem(
      colors = MaterialTheme.colorScheme.listItem,
      headlineContent = {
        OutlinedTextField(
            modifier = Modifier.fillMaxWidth(),
            colors =
                TextFieldDefaults.colors(
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                ),
            textStyle = MaterialTheme.typography.bodyMedium,
            value = value,
            onValueChange = onValueChange,
            label = { Text(label) },
            singleLine = true,
            visualTransformation =
                if (isPassword) PasswordVisualTransformation() else VisualTransformation.None,
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
        )
      },
  )
}

@Preview(showSystemUi = true)
@Composable
private fun ProxySettingsPreview() {
  AppTheme {
    ProxySettingsScreen(
        state =
            ProxySettingsUiState(
                loaded = true,
                type = ProxyType.SOCKS5,
                host = "127.0.0.1",
                port = "1080",
                username = "user",
                enabled = true,
                routeTailscaleTraffic = true,
                routeDeviceTraffic = false,
            ),
        isTesting = false,
        onTypeChange = {},
        onHostChange = {},
        onPortChange = {},
        onUsernameChange = {},
        onPasswordChange = {},
        onEnabledChange = {},
        onRouteTailscaleTrafficChange = {},
        onRouteDeviceTrafficChange = {},
        onSave = {},
        onTest = {},
        backToSettings = {},
        isTv = false,
    )
  }
}
