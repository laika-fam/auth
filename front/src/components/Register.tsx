import { createSignal, Show } from "solid-js";

import { postForm } from "../scripts/account";
import Status, { errorStatus, progressStatus, type StatusMessage, successStatus } from "./Status";

export default function Register() {
  const insideOauth = new URLSearchParams(window.location.search).has("state");
  const [email, setEmail] = createSignal("");
  const [givenName, setGivenName] = createSignal("");
  const [familyName, setFamilyName] = createSignal("");

  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    insideOauth ? errorStatus("this can't be done from inside an oauth flow") : undefined,
  );

  // https://www.unicode.org/reports/tr35/tr35-personNames.html#cldr-person-names
  const SURNAME_FIRST = new Set(["ja", "ko", "vi", "yue", "zh", "hu", "mn", "km", "hmn", "te"]);

  const familyNameFirst = SURNAME_FIRST.has(
    new Intl.Locale(Intl.NumberFormat().resolvedOptions().locale).language,
  );

  // names are not limited server-side, only whitelisted users can complete this anyway
  const givenNameEl = (
    <label>
      given name:{" "}
      <input
        type="text"
        placeholder="Stewart Gilligan"
        maxlength="67"
        required
        name="given-name"
        autocomplete="given-name"
        value={givenName()}
        onInput={(event) => setGivenName(event.currentTarget.value)}
      />
    </label>
  );
  const familyNameEl = (
    <label>
      family name:{" "}
      <input
        type="text"
        placeholder="Griffin"
        maxlength="67"
        required
        name="family-name"
        autocomplete="family-name"
        value={familyName()}
        onInput={(event) => setFamilyName(event.currentTarget.value)}
      />
    </label>
  );

  return (
    <>
      <h1>register</h1>
      <Show when={!insideOauth}>
        <p>
          If you believe you should have access, but you do not, please contact the administrator.
        </p>

        <form
          style={{ display: "flex", "flex-direction": "column", gap: "4px" }}
          method="post"
          onSubmit={(event) => {
            event.preventDefault();
            void (async () => {
              const trimmed = email().trim();
              setEmail(trimmed);
              setPending(true);
              setMessage(progressStatus("registering..."));
              try {
                const result = await postForm(
                  "/account/register",
                  new URLSearchParams({
                    given_name: givenName(),
                    family_name: familyName(),
                    email: trimmed,
                  }),
                );
                setMessage(result.ok ? successStatus(result.message) : errorStatus(result.message));
                if (result.ok && result.location) {
                  window.location.assign(result.location);
                }
              } catch {
                setMessage(errorStatus("something went wrong"));
              } finally {
                setPending(false);
              }
            })();
          }}
        >
          {familyNameFirst ? (
            <>
              {familyNameEl}
              {givenNameEl}
            </>
          ) : (
            <>
              {givenNameEl}
              {familyNameEl}
            </>
          )}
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
          <label style={{ width: "fit-content" }}>
            <button type="submit" disabled={pending()}>
              go
            </button>
          </label>
        </form>
      </Show>
      <Status message={message()} />
      already have an account? <a href="/sign-in">sign in</a>
    </>
  );
}
