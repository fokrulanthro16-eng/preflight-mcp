import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "preflight-mcp | AI Agent Safety Firewall & Flight Recorder",
  description:
    "Deterministic MCP safety firewall, ephemeral Sandcovery cloud dry-run sandbox, and tamper-evident SHA-256 flight recorder.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable} overflow-x-hidden`}>
      <body className="min-h-screen w-full overflow-x-hidden bg-[#F7F7F8] font-sans text-[#09090B] antialiased selection:bg-zinc-200 selection:text-[#09090B]">
        {children}
      </body>
    </html>
  );
}
