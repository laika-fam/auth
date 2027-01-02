import { createContext, createSignal, useContext, type Accessor, type ParentProps } from "solid-js";

import { type AccountSession, loadSession, reloadOnRestore } from "../scripts/lib.ts";
import { errorStatus, progressStatus, type StatusMessage } from "./Status.tsx";

export interface PageSession {
  session: Accessor<AccountSession | undefined>;
  loadMessage: Accessor<StatusMessage | undefined>;
}

export const SessionContext = createContext<PageSession | null>(null);

export function SessionProvider(props: ParentProps) {
  const parent = useContext(SessionContext);
  if (parent) {
    return props.children;
  }
  return <SessionOwner>{props.children}</SessionOwner>;
}

function SessionOwner(props: ParentProps) {
  const [session, setSession] = createSignal<AccountSession>();
  const [loadMessage, setLoadMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking your session..."),
  );

  reloadOnRestore();
  loadSession({
    onSession: (current) => {
      setSession(current);
      setLoadMessage(undefined);
    },
    onMissing: () => window.location.replace("/sign-in"),
    onError: () => setLoadMessage(errorStatus("couldn't load your session")),
  });

  return <SessionContext value={{ session, loadMessage }}>{props.children}</SessionContext>;
}
