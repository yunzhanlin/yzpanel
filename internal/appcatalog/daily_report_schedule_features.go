package appcatalog

import "errors"

const DailyReportScheduleFeature = "daily-report-schedule-v1"
const DailyReportScheduleVersion = "1.4.1"
const DailyReportOutboundWorkspaceFeature = "daily-report-outbound-workspace-v1"
const DailyReportOutboundWorkspaceVersion = "1.4.2"

func DailyReportScheduleSupported(version string) bool {
	return version == DailyReportScheduleVersion || version == DailyReportOutboundWorkspaceVersion
}

func validateDailyReportScheduleRequirement(m Manifest, available func(string) bool) (bool, error) {
	comparison, comparable := CompareVersions(m.Version, DailyReportScheduleVersion)
	required := m.ID == "daily-report" && comparable && comparison >= 0
	for _, feature := range m.RequiredPanelFeatures {
		required = required || feature == DailyReportScheduleFeature || feature == DailyReportOutboundWorkspaceFeature
	}
	if !required {
		return false, nil
	}
	if m.ID != "daily-report" || !DailyReportScheduleSupported(m.Version) || m.Delivery.Provider != "panel-module" ||
		m.Delivery.Target != m.ID || m.Delivery.ManageRoute != "app-modules" {
		return true, errors.New("日报生成时间须绑定完整版本和面板处理器")
	}
	requirements := []string{DailyReportScheduleFeature}
	if m.Version == DailyReportOutboundWorkspaceVersion {
		requirements = append(requirements, DailyReportOutboundWorkspaceFeature)
	}
	if len(m.RequiredPanelFeatures) != len(requirements) {
		return true, errors.New("日报版本未绑定完整生成与推送能力")
	}
	for i, feature := range requirements {
		if m.RequiredPanelFeatures[i] != feature {
			return true, errors.New("日报版本未绑定完整生成与推送能力")
		}
		if available == nil || !available(feature) {
			return true, errors.New("当前面板缺少日报生成或推送工作台，请先升级面板")
		}
	}
	return true, nil
}
