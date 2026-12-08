import type { Metadata } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans, IBM_Plex_Serif } from "next/font/google";
import "./globals.css";
import { MountsProvider } from "@/lib/mounts";
import { ToastProvider } from "@/lib/toast";
import { ActivityProvider } from "@/lib/activity";
import { WorkspaceProvider } from "@/lib/workspace";
import Shell from "@/components/shell";

// next/font downloads these at build time and self-hosts them from /_next,
// so the packaged desktop app never needs the network at runtime.
const sans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-plex-sans",
  display: "swap",
});
const mono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-plex-mono",
  display: "swap",
});
const serif = IBM_Plex_Serif({
  subsets: ["latin"],
  weight: ["400", "600"],
  variable: "--font-plex-serif",
  display: "swap",
});

export const metadata: Metadata = {
  title: "SUTRAM Workstation",
  description: "SUTRAM-FS forensic filesystem workstation",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable} ${serif.variable}`}>
      <body>
        <ToastProvider>
          <ActivityProvider>
            <MountsProvider>
              <WorkspaceProvider>
                <Shell>{children}</Shell>
              </WorkspaceProvider>
            </MountsProvider>
          </ActivityProvider>
        </ToastProvider>
      </body>
    </html>
  );
}
