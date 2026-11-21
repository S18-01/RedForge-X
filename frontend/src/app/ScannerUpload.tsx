"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";

type Scanner = "trivy" | "nessus" | "nuclei";

const extensions: Record<Scanner, string> = {
  trivy: ".json",
  nessus: ".nessus",
  nuclei: ".jsonl",
};

export default function ScannerUpload() {
  const router = useRouter();
  const fileInput = useRef<HTMLInputElement>(null);
  const [scanner, setScanner] = useState<Scanner>("trivy");
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState(false);

  async function upload() {
    if (!file || loading) return;

    setLoading(true);
    setMessage("");
    setError(false);

    try {
      const form = new FormData();
      form.append("file", file);

      const response = await fetch(`/api/scans/${scanner}`, {
        method: "POST",
        body: form,
      });

      const result = await response.json();

      if (!response.ok) {
        throw new Error(
          typeof result.detail === "string"
            ? result.detail
            : `Upload failed (HTTP ${response.status})`
        );
      }

      if (result.status === "duplicate") {
        setMessage("This report was already imported. No duplicate findings created.");
      } else {
        setMessage(`Import successful. ${result.imported ?? 0} findings imported.`);
        router.refresh();
      }

      setFile(null);
      if (fileInput.current) fileInput.current.value = "";
    } catch (err) {
      setError(true);
      setMessage(err instanceof Error ? err.message : "Upload failed.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900 p-5">
      <h2 className="text-lg font-semibold">Scanner Report Upload</h2>
      <p className="mt-1 text-sm text-slate-400">
        Import authorized lab scan reports into RedForge X.
      </p>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <select
          value={scanner}
          onChange={(e) => {
            setScanner(e.target.value as Scanner);
            setFile(null);
            setMessage("");
            if (fileInput.current) fileInput.current.value = "";
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
        >
          <option value="trivy">Trivy</option>
          <option value="nessus">Nessus</option>
          <option value="nuclei">Nuclei</option>
        </select>

        <input
          ref={fileInput}
          type="file"
          accept={extensions[scanner]}
          onChange={(e) => {
            setFile(e.target.files?.[0] ?? null);
            setMessage("");
          }}
          className="max-w-full text-sm text-slate-300"
        />

        <button
          type="button"
          onClick={upload}
          disabled={!file || loading}
          className="rounded-lg bg-cyan-600 px-4 py-2 text-sm font-medium text-white hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-40"
        >
          {loading ? "Uploading..." : "Upload Report"}
        </button>
      </div>

      {message && (
        <p role="status" className={`mt-3 text-sm ${error ? "text-red-400" : "text-emerald-400"}`}>
          {message}
        </p>
      )}
    </section>
  );
}
