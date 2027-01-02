import { createSignal, Show, useContext } from "solid-js";

import { postForm } from "../scripts/lib.ts";
import { SessionContext, SessionProvider } from "./Session.tsx";
import Status, { errorStatus, progressStatus, type StatusMessage } from "./Status";

export default function SignOut() {
  return (
    <SessionProvider>
      <SignOutPanel />
    </SessionProvider>
  );
}

function SignOutPanel() {
  const page = useContext(SessionContext);
  const [actionMessage, setActionMessage] = createSignal<StatusMessage | undefined>();

  return (
    <>
      <Show when={page?.session()}>
        {(current) => (
          <section>
            <p>
              signed in as {current().name} {`<${current().email}>`}
            </p>
            <button
              type="button"
              onClick={() => {
                setActionMessage(progressStatus("signing out..."));
                void (async () => {
                  try {
                    const result = await postForm("/logout");
                    if (result.ok) {
                      window.location.replace("/sign-in?signed_out=1");
                      return;
                    }
                    setActionMessage(errorStatus(result.message));
                  } catch {
                    setActionMessage(errorStatus("couldn't sign out"));
                  }
                })();
              }}
            >
              sign out
            </button>
          </section>
        )}
      </Show>
      <Status message={actionMessage() ?? page?.loadMessage()} />
    </>
  );
}
