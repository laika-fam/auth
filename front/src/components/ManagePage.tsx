import { type AccountSession, loadSession, reloadOnRestore } from "../scripts/lib.ts";
import { errorStatus, progressStatus, type StatusMessage } from "./Status.tsx";
import { createSignal } from "solid-js";

export default function ManagePage() {
  const [session, setSession] = createSignal<AccountSession>();
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking your session..."),
  );

  reloadOnRestore();
  reloadOnRestore();
  loadSession({
    onSession: (s) => {
      setSession(s);
      setMessage(undefined);
    },
    onMissing: () => window.location.replace("/sign-in"),
    onError: () => setMessage(errorStatus("couldn't load your session")),
  });


  return <h1>manage account</h1>;
}
