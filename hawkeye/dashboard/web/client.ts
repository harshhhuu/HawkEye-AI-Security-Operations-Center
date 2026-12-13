import { useState } from "react";
export async function api(path: string, method = "GET", body?: unknown) {
  const res = await fetch("/api/" + path, {
    method,
    headers: {
      "Content-Type": "application/json",
      "X-Role": sessionStorage.role || "admin",
    },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const detail = (await res.json().catch(() => ({}))).detail;
    throw Error(
      typeof detail === "string"
        ? detail
        : res.status === 422
          ? "Check the IP addresses and numeric ranges."
          : "Request failed. Please retry.",
    );
  }
  return res.json();
}
export function download(name: string, value: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob([value], { type: "text/plain;charset=utf-8" }),
  );
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export function useAction<T>() {
  const [result, set] = useState<T>(),
    [error, fail] = useState(""),
    [busy, setBusy] = useState(false);
  async function run(fn: () => Promise<T>) {
    if (busy) return;
    setBusy(true);
    fail("");
    set(undefined);
    try {
      set(await fn());
    } catch (e) {
      fail((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return { run, result, busy, error, clear: () => set(undefined) };
}
