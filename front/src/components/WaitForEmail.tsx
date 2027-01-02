import { createSignal, onSettled, Show } from "solid-js";

import { postForm, reloadOnRestore } from "../scripts/account.ts";
import Status, {
  errorStatus,
  progressStatus,
  type StatusMessage,
  successStatus,
} from "./Status.tsx";

type PendingEmailKind = "register" | "sign-in-standalone" | "sign-in-oauth" | "manage";

type PendingEmail = {
  email: string;
  kind: PendingEmailKind;
  successfully_consumed: boolean;
};

export default function WaitForEmail() {
  const [pendingEmail, setPendingEmail] = createSignal<PendingEmail | undefined>();
  const [otp, setOtp] = createSignal("");
  const [pending, setPending] = createSignal(false);
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking for pending email..."),
  );

  reloadOnRestore();
  onSettled(() => {
    void (async () => {
      try {
        const response = await fetch("/email", { cache: "no-store" });
        if (response.ok) {
          setMessage(successStatus(""));
          setPendingEmail(await response.json());
        } else {
          const { message } = await response.json();
          setMessage(errorStatus(message));
        }
      } catch {
        setMessage(errorStatus("couldn't ask about pending email"));
      }
    })();
  });

  const VERB = {
    register: "registration",
    "sign-in-standalone": "login",
    "sign-in-oauth": "login",
    manage: "account management action",
    "": "",
  };

  const linkContinuationSentence =
    pendingEmail()?.kind === "sign-in-oauth" ? (
      <>Then reload this page.</>
    ) : (
      <>Then continue in the newly opened tab.</>
    );

  return (
    <>
      <Status message={message()} />
      <Show when={pendingEmail()}>
        <p>
          Check <strong>{pendingEmail()?.email}</strong> for an email to confirm your{" "}
          {VERB[pendingEmail()?.kind ?? ""]}. Then do one of the following:
        </p>
        <ol>
          <li>
            <form
              method="post"
              action="/email/otp"
              onSubmit={(event) => {
                // fetch cannot read a cross-origin Location, so OAuth OTP uses a native POST
                if (pendingEmail()?.kind === "sign-in-oauth") {
                  return;
                }
                event.preventDefault();
                void (async () => {
                  setPending(true);
                  setMessage(progressStatus("checking that code..."));
                  try {
                    const result = await postForm(
                      "/email/otp",
                      new URLSearchParams({ otp: otp() }),
                    );
                    if (result.ok && result.location) {
                      window.location.assign(result.location);
                    }
                    setMessage(errorStatus(result.message ?? "that code was not accepted"));
                  } catch {
                    setMessage(errorStatus("couldn't check that code"));
                  } finally {
                    setPending(false);
                  }
                })();
              }}
            >
              <label>
                Enter the code from the email to continue (it looks like{" "}
                <pre style={{ display: "inline" }}>ruby-crowned-kinglet-23</pre>):{" "}
                <input
                  type="text"
                  name="otp"
                  autocorrect="off"
                  autocomplete="false"
                  autofocus
                  value={otp()}
                  onInput={(event) => setOtp(event.currentTarget.value)}
                />
              </label>{" "}
              <button type="submit" disabled={pending()}>
                continue
              </button>
            </form>
          </li>
          <li>
            In <strong>this browser</strong>, click the link from the email.{" "}
            {linkContinuationSentence}
          </li>
        </ol>
        Refreshing will attempt to update the status shown here.
      </Show>
    </>
  );
}
