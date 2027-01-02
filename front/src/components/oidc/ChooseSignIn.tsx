import { createSignal, onSettled, Show } from "solid-js";

import { postForm, reloadOnRestore } from "../../scripts/account.ts";
import Status, { errorStatus, progressStatus, type StatusMessage } from "../Status.tsx";
import WaitForEmail from "../WaitForEmail.tsx";

export default function ChooseSignIn() {
  const [email, setEmail] = createSignal("");
  const [waitingForEmail, setWaitingForEmail] = createSignal(false);
  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal<StatusMessage | undefined>();

  const state = new URLSearchParams(window.location.search).get("state") ?? "";
  const fit = { width: "fit-content" };

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        const response = await fetch("/email", { cache: "no-store" });
        if (!response.ok) {
          return;
        }
        const pendingEmail = (await response.json()) as { kind?: string };
        if (pendingEmail.kind === "sign-in-oauth") {
          setWaitingForEmail(true);
        }
      } catch {
        setMessage(errorStatus("couldn't ask about pending email"));
      }
    })();
  });

  return (
    <Show when={!waitingForEmail()} fallback={<WaitForEmail />}>
      <div style={{ display: "flex", "flex-direction": "column" }}>
        <form action="/oidc/login/choice/goog" method="post">
          <input type="hidden" name="state" value={state} />
          <label style={fit}>
            <button type="submit">sign in with goog</button>
          </label>
        </form>
        <label style={fit}>
          <button>sign in with passkey</button>
        </label>
        <form
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            void (async () => {
              const trimmed = email().trim();
              setEmail(trimmed);
              setPending(true);
              setMessage(progressStatus("sending a code..."));
              try {
                const result = await postForm(
                  "/oidc/login/choice/email",
                  new URLSearchParams({ email: trimmed, state }),
                );
                if (result.ok && result.location) {
                  window.location.assign(result.location);
                  return;
                }
                setMessage(errorStatus(result.message ?? "sign-in is not available"));
              } catch {
                setMessage(errorStatus("couldn't send that email"));
              } finally {
                setPending(false);
              }
            })();
          }}
        >
          <label>
            or, enter your email address:{" "}
            <input
              type="email"
              placeholder="fraud@enron.com"
              maxlength="90"
              required
              name="email"
              autocomplete="email"
              value={email()}
              onInput={(event) => setEmail(event.currentTarget.value)}
            />{" "}
          </label>
          <label style={fit}>
            <button type="submit" disabled={pending()}>
              email me a code
            </button>
          </label>
        </form>
        <Status message={message()} />
      </div>
    </Show>
  );
}
