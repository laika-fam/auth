import { createSignal, onSettled, Show } from "solid-js";

import {
  type AccountSession,
  currentSession,
  postAccount,
  reloadOnRestore,
} from "../scripts/account";

export default function SignOut() {
  const [session, setSession] = createSignal<AccountSession>();
  const [message, setMessage] = createSignal("");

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
      } catch {
        setMessage("couldn't load your session");
      }
    })();
  });

  return (
    <>
      <Show when={session()}>
        {(current) => (
          <section>
            <p>
              signed in as {current().name} ({current().email})
            </p>
            <button
              type="button"
              onClick={() => {
                void (async () => {
                  try {
                    const result = await postAccount("/logout");
                    if (result.ok) {
                      window.location.replace("/sign-in?signed_out=1");
                      return;
                    }
                    setMessage(result.message);
                  } catch {
                    setMessage("couldn't sign out");
                  }
                })();
              }}
            >
              sign out
            </button>
          </section>
        )}
      </Show>
      <p role="status">{message()}</p>
    </>
  );
}
