import { createSignal } from "solid-js";

export default function ChooseSignIn() {
  const [email, setEmail] = createSignal("");

  const state = new URLSearchParams(window.location.search).get("state") ?? "";
  const fit = { width: "fit-content" };

  return (
    <div style={{ display: "flex", "flex-direction": "column" }}>
      <form action="/oidc/choice/goog" method="post">
        <input type="hidden" name="state" value={state} />
        <label style={fit}>
          <button type="submit">sign in with goog</button>
        </label>
      </form>
      <label style={fit}>
        <button>sign in with passkey</button>
      </label>
      <form action="/oidc/choice/email" method="post">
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
          <button type="submit">email me a code</button>
        </label>
      </form>
    </div>
  );
}
