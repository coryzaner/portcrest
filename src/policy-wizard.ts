export const POLICY_WIZARD_STEPS = [
  { id: 1, title: "Name and default action" },
  { id: 2, title: "Device and exception rules" },
  { id: 3, title: "AV scan and DLP" },
  { id: 4, title: "Assign endpoints and save" },
] as const;

export function wizardStepTitle(step: number): string {
  return POLICY_WIZARD_STEPS.find((item) => item.id === step)?.title || POLICY_WIZARD_STEPS[0].title;
}

export function clampWizardStep(step: number): number {
  if (!Number.isFinite(step)) return 1;
  return Math.max(1, Math.min(POLICY_WIZARD_STEPS.length, Math.round(step)));
}
