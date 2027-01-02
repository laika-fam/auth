import { onSettled } from "solid-js";

export interface AccountSession {
  name: string;
  email: string;
}

export async function currentSession(): Promise<AccountSession | undefined> {
  const response = await fetch("/account/session", { cache: "no-store" });
  if (response.status === 401) {
    return undefined;
  }
  if (!response.ok) {
    throw new Error(`session lookup failed: ${response.status}`);
  }
  return (await response.json()) as AccountSession;
}

export async function postForm(path: string, body?: URLSearchParams) {
  const response = await fetch(path, { method: "POST", redirect: "follow", body });
  let message = response.ok ? "" : "something went wrong :(";
  try {
    const data = (await response.json()) as { message?: string };
    message = data.message ?? message;
  } catch {
    // no JSON body
  }

  if (response.redirected) {
    return { ok: response.ok, message, location: response.url };
  }

  return { ok: response.ok, message };
}

// grr bfcache
export function reloadOnRestore() {
  const onPageShow = (event: PageTransitionEvent) => {
    if (event.persisted) {
      window.location.reload();
    }
  };
  onSettled(() => {
    window.addEventListener("pageshow", onPageShow);
    return () => window.removeEventListener("pageshow", onPageShow);
  });
}

export function loadSession(handlers: {
  onSession: (session: AccountSession) => void;
  onMissing: () => void;
  onError: () => void;
}) {
  onSettled(() => {
    void (async () => {
      try {
        const current = await currentSession();
        if (!current) {
          return handlers.onMissing();
        }
        handlers.onSession(current);
      } catch {
        handlers.onError();
      }
    })();
  });
}
