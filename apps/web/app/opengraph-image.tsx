import { ImageResponse } from "next/og";
import { BRAND_ICON_SVG } from "@/lib/brand-icon";

export const alt = "WAFGap: which of your endpoints are only safe because of your WAF?";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

/** The link preview on X, LinkedIn, Slack… Rendered at build time. */
export default function OpenGraphImage() {
  const icon = `data:image/svg+xml;base64,${Buffer.from(BRAND_ICON_SVG).toString("base64")}`;
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", flexDirection: "column", justifyContent: "space-between", padding: 72, background: "#18181b", color: "#fafafa" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 24, fontSize: 44 }}>
          <img src={icon} width={72} height={72} alt="" />
          WAFGap
        </div>
        <div style={{ display: "flex", fontSize: 72, lineHeight: 1.15 }}>Which of your endpoints are only safe because of your WAF?</div>
        <div style={{ display: "flex", alignItems: "center", gap: 24, fontSize: 32, color: "#d4d4d8" }}>
          <div style={{ display: "flex", padding: "8px 20px", borderRadius: 8, background: "#ef4444", color: "#ffffff" }}>Likely exposed</div>
          GET /api/search · SQL injection
        </div>
      </div>
    ),
    size,
  );
}
