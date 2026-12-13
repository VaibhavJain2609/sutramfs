export const NAV: { href: string; label: string; hint: string }[] = [
  { href: "/", label: "Evidence", hint: "Add an image or device, identify and mount volumes" },
  { href: "/overview", label: "Overview", hint: "Findings, evidence and disk layout" },
  { href: "/browse", label: "Files", hint: "Browse live, deleted and disguised files" },
  { href: "/timeline", label: "Timeline", hint: "MACB events per day" },
  { href: "/journal", label: "Journal", hint: "$UsnJrnl, $LogFile, jbd2 and other journals" },
  { href: "/carve", label: "Carving", hint: "Signature carving and record remnants" },
  { href: "/recovery", label: "Recovery", hint: "Export deleted files, rebuild directory trees" },
  { href: "/report", label: "Report", hint: "Build and export the examination report" },
];
