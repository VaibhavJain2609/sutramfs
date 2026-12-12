import type { Metadata } from "next";
import localFont from "next/font/local";
import "./globals.css";
import { MountsProvider } from "@/lib/mounts";
import { ToastProvider } from "@/lib/toast";
import { ActivityProvider } from "@/lib/activity";
import { WorkspaceProvider } from "@/lib/workspace";
import Shell from "@/components/shell";

// IBM Plex (latin subset, OFL-1.1, from @fontsource) is vendored in
// app/fonts so neither the build nor the packaged app needs the network.
const sans = localFont({
  src: [
    { path: "./fonts/ibm-plex-sans-latin-400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/ibm-plex-sans-latin-500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/ibm-plex-sans-latin-600-normal.woff2", weight: "600", style: "normal" },
    { path: "./fonts/ibm-plex-sans-latin-700-normal.woff2", weight: "700", style: "normal" },
  ],
  variable: "--font-plex-sans",
  display: "swap",
});
const mono = localFont({
  src: [
    { path: "./fonts/ibm-plex-mono-latin-400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/ibm-plex-mono-latin-500-normal.woff2", weight: "500", style: "normal" },
    { path: "./fonts/ibm-plex-mono-latin-600-normal.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-plex-mono",
  display: "swap",
});
const serif = localFont({
  src: [
    { path: "./fonts/ibm-plex-serif-latin-400-normal.woff2", weight: "400", style: "normal" },
    { path: "./fonts/ibm-plex-serif-latin-600-normal.woff2", weight: "600", style: "normal" },
  ],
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
