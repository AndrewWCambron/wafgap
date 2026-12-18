/**
 * The WAFGap icon: a shield split by a gap, its exposed half in the "likely exposed" red.
 * app/icon.svg is a copy of this markup (test/brand-icon.test.ts keeps them equal);
 * app/apple-icon.tsx renders it as a PNG.
 */
export const BRAND_ICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
  <rect width="32" height="32" rx="7" fill="#18181b"/>
  <path d="M15 4.4 6 8v7c0 6.5 4.2 11.2 9 12.7z" fill="#fafafa"/>
  <path d="M17 4.4 26 8v7c0 6.5-4.2 11.2-9 12.7z" fill="#ef4444"/>
</svg>
`;
