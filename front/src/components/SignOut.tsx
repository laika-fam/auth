import { createSignal, onSettled, Show } from "solid-js";

import {
  type AccountSession,
  currentSession,
  postAccount,
  reloadOnRestore,
} from "../scripts/account";
import Status, { errorStatus, progressStatus, type StatusMessage } from "./Status";

export default function SignOut() {
  const [session, setSession] = createSignal<AccountSession>();
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking your session..."),
  );

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        const current = await currentSession();
        if (!current) {
          window.location.replace("/sign-in");
          return;
        }
        setSession(current);
        setMessage(undefined);
      } catch {
        setMessage(errorStatus("couldn't load your session"));
      }
    })();
  });

  return (
    <>
      <Show when={session()}>
        {(current) => (
          <section>
            <p>
              signed in as {current().name} {`<${current().email}>`}
            </p>
            <button
              type="button"
              onClick={() => {
                setMessage(progressStatus("signing out..."));
                void (async () => {
                  try {
                    const result = await postAccount("/logout");
                    if (result.ok) {
                      window.location.replace("/sign-in?signed_out=1");
                      return;
                    }
                    setMessage(errorStatus(result.message));
                  } catch {
                    setMessage(errorStatus("couldn't sign out"));
                  }
                })();
              }}
            >
              sign out
            </button>
          </section>
        )}
      </Show>
      <Status message={message()} />
    </>
  );
}
