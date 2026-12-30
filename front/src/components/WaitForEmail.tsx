import { createSignal, onSettled, Show } from "solid-js";

import { reloadOnRestore } from "../scripts/account.ts";
import Status, { errorStatus, progressStatus, type StatusMessage, successStatus } from "./Status.tsx";

type PendingEmailKind = "register" | "sign-in" | "manage";

type PendingEmail = {
  email: string;
  kind: PendingEmailKind;
};

export default function WaitForEmail() {
  const [pendingEmail, setPendingEmail] = createSignal<PendingEmail | undefined>();
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking for pending email..."),
  );

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        const response = await fetch("/account/email", { cache: "no-store" });
        if (response.ok) {
          setMessage(successStatus(""));
          setPendingEmail(await response.json());
        } else {
          const { message } = await response.json();
          setMessage(errorStatus(message));
        }
      } catch {
        setMessage(errorStatus("couldn't ask about pending email"));
      }
    })();
  });

  return (
    <>
      <Status message={message()} />
      <Show when={pendingEmail()}>
        check inbox {pendingEmail()?.email} for a {pendingEmail()?.kind} type email
        <p>
          you are waiting for an email... enter otp... or click magic link and refresh this page...
        </p>
      </Show>
    </>
  );
}
