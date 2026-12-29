import { createSignal, onSettled } from "solid-js";

import { currentSession, reloadOnRestore } from "../scripts/account";
import Status, { errorStatus, progressStatus, type StatusMessage, successStatus } from "./Status";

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
  const [message, setMessage] = createSignal(
    initialMessage(new URLSearchParams(window.location.search)),
  );

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        if (await currentSession()) {
          window.location.replace("/");
        }
      } catch {
        setMessage(errorStatus("couldn't load your session"));
      }
    })();
  });

  return (
    <>
      <h1>sign in</h1>
      <Status message={message()} />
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
          onSubmit={() => setMessage(progressStatus("signing in with goog..."))}
        >
          <button type="submit">sign in with goog</button>
        </form>
        {/* TODO: passkey and email OTP sign-in */}
        <button type="button" disabled>
          sign in with passkey (coming soon)
        </button>
        <button type="button" disabled>
          sign in with email OTP (coming soon)
        </button>
        <a href="/register">register an email</a>
      </div>
    </>
  );
}
