import type { Metadata } from "next";
import type { ReactNode } from "react";

import "./globals.css";

export const metadata: Metadata = {
  title: "AgentCore Shield Playground",
  description: "Red and Blue team replay of OWASP agentic and MCP attacks against Amazon Bedrock AgentCore.",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-navy-950 font-sans antialiased">{children}</body>
    </html>
  );
}
