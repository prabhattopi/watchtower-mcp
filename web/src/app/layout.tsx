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
  title: "Watchtower MCP — Self-Healing Dependency Drift Control Room",
  description:
    "24/7 API & dependency drift detector with exact import-line tracing, prompt-injection guards, MCP tools, and HMAC-SHA256 human approval gates.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrainsMono.variable} dark`}>
      <body className="min-h-screen bg-[#070b14] font-sans text-slate-200 antialiased">
        {children}
      </body>
    </html>
  );
}