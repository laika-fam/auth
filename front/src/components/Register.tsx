import { createSignal, Show } from "solid-js";

import { postAccount } from "../scripts/account";
import Status, { errorStatus, progressStatus, type StatusMessage, successStatus } from "./Status";

export default function Register() {
  const insideOauth = new URLSearchParams(window.location.search).has("state");
  const [email, setEmail] = createSignal("");
  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    insideOauth ? errorStatus("this can't be done from inside an oauth flow") : undefined,
  );

  const register = async () => {
    const trimmed = email().trim();
    setEmail(trimmed);
    setPending(true);
    setMessage(progressStatus("registering..."));
    try {
      const result = await postAccount(
        "/account/register",
        new URLSearchParams({ email: trimmed }),
      );
      setMessage(result.ok ? successStatus(result.message) : errorStatus(result.message));
    } catch {
      setMessage(errorStatus("something went wrong"));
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
      <Status message={message()} />
      already have an account? <a href="/sign-in">sign in</a>
    </>
  );
}
