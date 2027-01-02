import { createSignal, onSettled, Show } from "solid-js";

import { currentSession, postForm, reloadOnRestore } from "../scripts/account";
import Status, { errorStatus, progressStatus, type StatusMessage, successStatus } from "./Status";
import WaitForEmail from "./WaitForEmail";

const errors = new Map([
  ["goog", "goog sign-in didn't finish"],
  ["denied", "you aren't allowed here"],
]);

function initialMessage(params: URLSearchParams): StatusMessage | undefined {
  const error = errors.get(params.get("error") ?? "");
  if (error) {
    return errorStatus(error);
  }
  return params.has("signed_out") ? successStatus("signed out") : undefined;
}

export default function SignIn() {
  const insideOauth = new URLSearchParams(window.location.search).has("state");
  const [email, setEmail] = createSignal("");
  const [waitingForEmail, setWaitingForEmail] = createSignal(false);
  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal(
    insideOauth
      ? errorStatus("this can't be done from inside an oauth flow")
      : initialMessage(new URLSearchParams(window.location.search)),
  );

  const fit = { width: "fit-content" };

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        if (await currentSession()) {
          window.location.replace("/");
          return;
        }
      } catch {
        setMessage(errorStatus("couldn't load session"));
        return;
      }
      try {
        const response = await fetch("/email", { cache: "no-store" });
        if (!response.ok) {
          return;
        }
        const pendingEmail = (await response.json()) as { kind?: string };
        if (pendingEmail.kind === "sign-in-standalone") {
          setWaitingForEmail(true);
        }
      } catch {
        setMessage(errorStatus("couldn't ask about pending email"));
      }
    })();
  });

  const sendEmail = async () => {
    const trimmed = email().trim();
    setEmail(trimmed);
    setPending(true);
    setMessage(progressStatus("sending a code..."));
    try {
      const result = await postForm(
        "/account/sign-in/email",
        new URLSearchParams({ email: trimmed }),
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
  };

  return (
    <Show when={!waitingForEmail()} fallback={<WaitForEmail />}>
      <h1>sign in</h1>
      <Status message={message()} />
      <Show when={!insideOauth}>
        <div
          style={{
            display: "flex",
            "flex-direction": "column",
            "align-items": "flex-start",
            gap: "4px",
          }}
        >
          <form
            action="/account/sign-in/goog"
            method="post"
            onSubmit={() => setMessage(progressStatus("going to goog..."))}
          >
            <button type="submit">sign in with goog</button>
          </form>
          <button type="button" disabled>
            sign in with passkey (coming soon)
          </button>
          <form
            method="post"
            onSubmit={(event) => {
              event.preventDefault();
              void sendEmail();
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
          <div style={{ display: "inline-block" }}>
            are you new?{" "}
            <a href="/register">
              register
            </a>
          </div>
        </div>
      </Show>
    </Show>
  );
}
