// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

package patchstate

// The Microsoft Update classification of a missing Windows update, as a short key. The client reports it in
// wua.scan (member "classification", taken from the category of type UpdateClassification by its fixed category ID);
// for results of older clients the server derives it from the English category names. "" = not known (an older
// client with a localized or missing classification name, or a Linux package).
const (
	ClassSecurity     = "security"
	ClassCritical     = "critical"
	ClassDefinition   = "definition"
	ClassUpdateRollup = "update_rollup"
	ClassUpdates      = "updates"
	ClassFeaturePack  = "feature_pack"
	ClassServicePack  = "service_pack"
	ClassTools        = "tools"
	ClassDrivers      = "drivers"
	ClassUpgrades     = "upgrades"
	ClassOther        = "other"
)

// The names of the three groups the counts of a Windows scan fall into (MSRC severity Critical; Important, Moderate and
// Low; no severity). "Critical" alone would be confused with the classification "Critical Updates".
const (
	GroupCritical = "critical security"
	GroupSecurity = "security"
	GroupOther    = "non-security"
)

// Classifications lists the keys in display order (the order of the filter list).
var Classifications = []string{ClassSecurity, ClassCritical, ClassUpdateRollup, ClassUpdates, ClassDefinition,
	ClassFeaturePack, ClassServicePack, ClassUpgrades, ClassDrivers, ClassTools, ClassOther}

var classLabels = map[string]string{
	ClassSecurity: "Security Updates", ClassCritical: "Critical Updates", ClassDefinition: "Definition Updates",
	ClassUpdateRollup: "Update Rollups", ClassUpdates: "Updates", ClassFeaturePack: "Feature Packs",
	ClassServicePack: "Service Packs", ClassTools: "Tools", ClassDrivers: "Drivers", ClassUpgrades: "Upgrades",
	ClassOther: "Other",
}

// ClassificationLabel gives the name Microsoft uses for a classification key ("" for an unknown key or "").
func ClassificationLabel(key string) string { return classLabels[key] }

// classFromName maps the English Microsoft Update classification names (as WUA reports them on an English system)
// to their keys; used for results of clients that don't send "classification".
var classFromName = map[string]string{
	"Security Updates": ClassSecurity, "Critical Updates": ClassCritical, "Definition Updates": ClassDefinition,
	"Update Rollups": ClassUpdateRollup, "Updates": ClassUpdates, "Feature Packs": ClassFeaturePack,
	"Service Packs": ClassServicePack, "Tools": ClassTools, "Drivers": ClassDrivers, "Upgrades": ClassUpgrades,
}
