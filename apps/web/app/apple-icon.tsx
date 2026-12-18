import { ImageResponse } from "next/og";
import { BRAND_ICON_SVG } from "@/lib/brand-icon";

export const size = { width: 180, height: 180 };
export const contentType = "image/png";

/** iOS home-screen icon: the same SVG as app/icon.svg, rendered at build time. */
export default function AppleIcon() {
  const src = `data:image/svg+xml;base64,${Buffer.from(BRAND_ICON_SVG).toString("base64")}`;
  return new ImageResponse(
    <img src={src} width={size.width} height={size.height} alt="" />,
    size,
  );
}
