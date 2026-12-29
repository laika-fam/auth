import { createSignal, Show } from "solid-js";

import { postAccount } from "../scripts/account";

export default function Register() {
  const insideOauth = new URLSearchParams(window.location.search).has("state");
  const [email, setEmail] = createSignal("");
  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal(
    insideOauth ? "this can't be done from inside an oauth flow" : "",
  );

  const register = async () => {
    const trimmed = email().trim();
    setEmail(trimmed);
    setPending(true);
    setMessage("");
    try {
      const result = await postAccount(
        "/account/api/register",
        new URLSearchParams({ email: trimmed }),
      );
      setMessage(result.message);
    } catch {
      setMessage("something went wrong");
    } finally {
      setPending(false);
    }
  };

  return (
    <>
      <h1>register</h1>
      {/* TODO: name field, once there is somewhere to store it */}
      <Show when={!insideOauth}>
        <form
          style={{ display: "flex", "flex-direction": "row", gap: "4px" }}
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            void register();
          }}
        >
          <label>
            email:{" "}
            <input
              type="email"
              placeholder="greeneggs@ham.com"
              maxlength="90"
              required
              name="email"
              autocomplete="email"
              value={email()}
              onInput={(event) => setEmail(event.currentTarget.value)}
            />
          </label>
          <button type="submit" disabled={pending()}>
            go
          </button>
        </form>
      </Show>
      <p role="status">{message()}</p>
      <a href="/account/signin/">already have an account? sign in</a>
    </>
  );
}
