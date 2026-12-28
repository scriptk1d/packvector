// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

//go:build !linux && !windows && !darwin

package platform

func platformContextMenuStatus(execPath string) IntegrationReport {
	return IntegrationReport{Platform: currentPlatformLabel(), ExecPath: execPath}
}

func platformInstallContextMenus(execPath string) (IntegrationReport, error) {
	return platformContextMenuStatus(execPath), nil
}

func platformUninstallContextMenus(execPath string) (IntegrationReport, error) {
	return platformContextMenuStatus(execPath), nil
}
