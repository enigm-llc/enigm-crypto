export type EnigmAttachmentLimits = {
  maximumPlaintextBytes?: number;
  maximumSendBytes?: number;
  maximumReceiveBytes?: number;
};

export const attachmentLimit = (
  limits: EnigmAttachmentLimits,
  direction: "maximumSendBytes" | "maximumReceiveBytes",
): number => {
  const maximum = limits[direction] ?? limits.maximumPlaintextBytes ?? 8 * 1024 * 1024;
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > 128 * 1024 * 1024)
    throw new Error("Invalid attachment size limit.");
  return maximum;
};
