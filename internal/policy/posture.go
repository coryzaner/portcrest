package policy

import "strings"

// ConstrainStorage applies a USB rule, then user and device risk, then encryption.
// Encryption runs last so a temporary grant cannot bypass requireEncryption.
// Only a device exception with EncryptionExempt skips that check.
func ConstrainStorage(doc Document, decision StorageDecision, device Device, user AccessUser, compliance string) StorageDecision {
	return ConstrainStorageWith(doc, decision, device, user, compliance, AccessComputer{})
}

func ConstrainStorageWith(doc Document, decision StorageDecision, device Device, user AccessUser, compliance string, computer AccessComputer) StorageDecision {
	decision = applyUSBWith(doc, decision, device, user, computer)
	decision = applyRisk(doc.Risk, decision, user.RiskLevel, compliance)
	decision = applyEncryption(doc, decision, device)
	if doc.Removable.ReadOnly && decision.Access == LevelWrite {
		decision.Access = LevelRead
	}
	return decision
}

func DecisionFromStorage(doc Document, chosen StorageDecision) Decision {
	decision := Decision{Action: Block, RuleID: chosen.ExceptionID, Reason: chosen.Reason}
	switch chosen.Access {
	case LevelWrite:
		decision.Action = Allow
	case LevelRead:
		decision.Action = Allow
		decision.ReadOnly = true
	case LevelAudit:
		decision.Action = Audit
		decision.ReadOnly = true
		decision.NoExec = true
	}
	if doc.Removable.BlockExecution {
		decision.NoExec = true
	}
	if chosen.Scan == "skip" && chosen.Access != LevelBlock && chosen.Reason == "device exception" {
		decision.Reason = "device exception; scan exempt"
	}
	return decision
}

func applyUSB(doc Document, decision StorageDecision, device Device) StorageDecision {
	return applyUSBWith(doc, decision, device, AccessUser{}, AccessComputer{})
}

func applyUSBWith(doc Document, decision StorageDecision, device Device, user AccessUser, computer AccessComputer) StorageDecision {
	if decision.Tier == "deny" || decision.Tier == "nobody" || decision.Tier == "unresolved" {
		return decision
	}
	usb := usbProbeWith(doc, device, user, computer)
	if usb.RuleID == "" {
		return decision
	}
	if usb.Action == Block {
		return StorageDecision{Access: LevelBlock, Tier: "usb", Reason: "usb rule", ExceptionID: usb.RuleID, Scan: "skip"}
	}
	if decision.Tier == "default" {
		access := LevelWrite
		scan := "enforce"
		if usb.Action == Audit {
			access = LevelAudit
			scan = "learn"
		} else if usb.ReadOnly {
			access = LevelRead
		}
		return StorageDecision{Access: access, Tier: "usb", Reason: "usb rule", ExceptionID: usb.RuleID, Scan: scan}
	}
	if usb.ReadOnly && decision.Access == LevelWrite {
		decision.Access = LevelRead
	}
	return decision
}

func usbProbe(doc Document, device Device) Decision {
	return usbProbeWith(doc, device, AccessUser{}, AccessComputer{})
}

func usbProbeWith(doc Document, device Device, user AccessUser, computer AccessComputer) Decision {
	probe := doc
	probe.Removable = Removable{}
	on := true
	device.Encrypted = &on
	if strings.TrimSpace(device.Class) == "" {
		device.Class = "storage"
	}
	person := user
	return EvaluateWith(probe, device, CompoundContext{User: &person, Endpoint: computer, Groups: computer.GroupIDs})
}

func applyRisk(risk RiskPolicy, decision StorageDecision, riskLevel, compliance string) StorageDecision {
	if !risk.Enabled || decision.Access == LevelBlock {
		return decision
	}
	level := strings.ToLower(strings.TrimSpace(riskLevel))
	if level == "" || level == "unknown" {
		return unknownRisk(decision, risk.UnknownRisk)
	}
	threshold := "high"
	if strings.EqualFold(risk.BlockUserRiskAt, "medium") {
		threshold = "medium"
	}
	if riskRank(level) >= riskRank(threshold) {
		return StorageDecision{Access: LevelBlock, Tier: decision.Tier, Reason: "user risk", ExceptionID: decision.ExceptionID, Scan: "skip"}
	}
	if risk.BlockNoncompliantDevice && strings.EqualFold(compliance, "noncompliant") {
		return StorageDecision{Access: LevelBlock, Tier: decision.Tier, Reason: "device noncompliant", ExceptionID: decision.ExceptionID, Scan: "skip"}
	}
	return decision
}

func unknownRisk(decision StorageDecision, mode string) StorageDecision {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "block":
		return StorageDecision{Access: LevelBlock, Tier: decision.Tier, Reason: "risk unknown", ExceptionID: decision.ExceptionID, Scan: "skip"}
	case "allow":
		return decision
	default:
		if decision.Access == LevelWrite {
			decision.Access = LevelRead
			decision.Reason = "risk unknown"
		}
		return decision
	}
}

func riskRank(level string) int {
	switch level {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	default:
		return 0
	}
}

func applyEncryption(doc Document, decision StorageDecision, device Device) StorageDecision {
	if !doc.Removable.RequireEncryption || encryptionExempt(doc, decision) {
		return decision
	}
	if decision.Access == LevelBlock {
		return decision
	}
	class := strings.ToLower(strings.TrimSpace(device.Class))
	if class != "" && class != "storage" && class != "volume" {
		return decision
	}
	if device.Encrypted != nil && !*device.Encrypted {
		if strings.EqualFold(doc.Removable.UnencryptedAction, "readOnly") {
			if decision.Access == LevelWrite {
				decision.Access = LevelRead
			}
			decision.Reason = "encryption required; write denied"
			return decision
		}
		return StorageDecision{Access: LevelBlock, Tier: decision.Tier, Reason: "encryption required", ExceptionID: decision.ExceptionID, Scan: "skip"}
	}
	if device.Encrypted == nil {
		if strings.EqualFold(doc.Removable.EncryptionUnknown, "block") {
			return StorageDecision{Access: LevelBlock, Tier: decision.Tier, Reason: "encryption required", ExceptionID: decision.ExceptionID, Scan: "skip"}
		}
		if decision.Access == LevelWrite {
			decision.Access = LevelRead
		}
		decision.Reason = "encryption unknown; write denied"
	}
	return decision
}

func encryptionExempt(doc Document, decision StorageDecision) bool {
	if decision.Reason != "device exception" {
		return false
	}
	for _, item := range doc.Exceptions {
		if item.ID == decision.ExceptionID && item.Kind == "device" && item.EncryptionExempt {
			return true
		}
	}
	return false
}
