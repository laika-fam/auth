import { createSignal, onSettled } from "solid-js";

import { currentSession, reloadOnRestore } from "../scripts/account";

const errors = new Map([
  ["goog", "goog sign-in didn't finish"],
  ["denied", "you aren't allowed here"],
]);

export default function SignIn() {
  const params = new URLSearchParams(window.location.search);
  const [message, setMessage] = createSignal(
    errors.get(params.get("error") ?? "") ?? (params.has("signed_out") ? "signed out" : ""),
  );

  const skipIfSignedIn = async () => {
    try {
      if (await currentSession()) {
        window.location.replace("/account/");
      }
    } catch {
      setMessage("couldn't load your session");
    }
  };

  reloadOnRestore();
  onSettled(() => {
    void skipIfSignedIn();
  });

  return (
    <>
      <h1>sign in</h1>
      <p role="status">{message()}</p>
      <div
        style={{
          display: "flex",
          "flex-direction": "column",
          "align-items": "flex-start",
          gap: "4px",
        }}
      >
        <form action="/account/api/goog" method="post">
          <button type="submit">sign in with goog</button>
        </form>
        {/* TODO: passkey and email OTP sign-in */}
        <button type="button" disabled>
          sign in with passkey (coming soon)
        </button>
        <button type="button" disabled>
          sign in with email OTP (coming soon)
        </button>
        <a href="/account/register/">register an email</a>
      </div>
    </>
  );
}
