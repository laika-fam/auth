import { createSignal, onSettled, Show } from "solid-js";

import { postForm, reloadOnRestore } from "../scripts/lib.ts";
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

const NO_PENDING_EMAIL =
  "you have no pending email, or it was already answered, or it may have expired";

export default function WaitForEmail() {
  const [pendingEmail, setPendingEmail] = createSignal<PendingEmail | undefined>();
  const [otp, setOtp] = createSignal("");
  const [pending, setPending] = createSignal(false);
  const [continuingOauth, setContinuingOauth] = createSignal(false);
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking for pending email..."),
  );

  const continueOauth = () => {
    const form = document.createElement("form");
    form.method = "post";
    form.action = "/email/continue";
    document.body.append(form);
    form.submit();
  };

  reloadOnRestore();
  onSettled(() => {
    let stopped = false;
    let timer: number | undefined;

    const loadPendingEmail = async () => {
      const response = await fetch("/email", { cache: "no-store" });
      if (response.ok) {
        const pending = (await response.json()) as PendingEmail;
        if (stopped) {
          return;
        }
        setPendingEmail(pending);
        if (pending.kind === "sign-in-oauth" && pending.successfully_consumed) {
          setContinuingOauth(true);
          setMessage(successStatus("email confirmed. continuing sign-in..."));
          continueOauth();
          return;
        }
        setMessage(successStatus(""));
        if (pending.kind === "sign-in-oauth") {
          timer = window.setTimeout(() => {
            void loadPendingEmail().catch(() => {
              if (!stopped) {
                setMessage(errorStatus("couldn't ask about pending email"));
              }
            });
          }, 1500);
        }
        return;
      }
      const { message } = (await response.json()) as { message?: string };
      if (!stopped) {
        setPendingEmail(undefined);
        setMessage(errorStatus(message ?? NO_PENDING_EMAIL));
      }
    };

    void loadPendingEmail().catch(() => {
      if (!stopped) {
        setMessage(errorStatus("couldn't ask about pending email"));
      }
    });

    return () => {
      stopped = true;
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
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
      <Show when={pendingEmail() && !continuingOauth()}>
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
