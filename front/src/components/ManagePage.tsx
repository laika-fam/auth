import { Maybe } from "claustrum";
import { createSignal, onSettled, Show } from "solid-js";

import { SessionProvider } from "./Session.tsx";
import SignInStatus from "./SignInStatus.tsx";
import Status, {
  errorStatus,
  progressStatus,
  type StatusMessage,
  successStatus,
} from "./Status.tsx";

export default function ManagePage() {
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    progressStatus("checking whether you can manage..."),
  );
  const [needReproof, setNeedReproof] = createSignal<boolean>(false);

  onSettled(() => {
    void (async () => {
      try {
        const maybeInstant = await fetch("/account/manage/status")
          .then((r) => r.json())
          .then((str: string) => Maybe(str).map(Temporal.Instant.from));
        maybeInstant.match({
          // redirect to send email page
          Nothing: () => {
            setMessage(successStatus(""));
            setNeedReproof(true);
          },
          Just: (i) => void setMessage(successStatus(`you can manage until ${i}`)),
        });
      } catch {
        setMessage(errorStatus("can't determine whether you can manage your account"));
      }
    })();
  });

  return (
    <SessionProvider>
      <h1>manage account</h1>
      <SignInStatus />
      <Status message={message()} />
      <Show
        when={!needReproof()}
        fallback={
          <>
            It has been too long since you last confirmed your email in this browser. In order to
            manage your account, you will need to verify your email again.
            <br />
            <form method="post" action="/email/manage">
              <button>Send me an email</button>
            </form>
          </>
        }
      >
        management actions coming soon...
      </Show>
    </SessionProvider>
  );
}
