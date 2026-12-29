export function isSafeEvidenceFilename(value: string): boolean {
  const filename = value.trim();
  const characters = [...filename];

  return characters.length > 0
    && characters.length <= 255
    && !filename.includes("/")
    && !filename.includes("\\")
    && !characters.some((character) => {
      const codePoint = character.codePointAt(0) ?? 0;
      return codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f);
    });
}
