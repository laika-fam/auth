import { createSignal, onSettled } from "solid-js";

import { postForm, reloadOnRestore } from "../scripts/account.ts";
import Status, {
  errorStatus,
  progressStatus,
  type StatusMessage,
  successStatus,
} from "./Status.tsx";

export default function ConfirmEmailLink() {
  const token = new URLSearchParams(window.location.search).get("token");
  const [message, setMessage] = createSignal<StatusMessage | undefined>(
    token
      ? progressStatus("confirming this email link...")
      : errorStatus("this email link is missing its token"),
  );

  reloadOnRestore();
  onSettled(() => {
    if (!token) {
      return;
    }
    void (async () => {
      try {
        const result = await postForm("/email/link/submit", new URLSearchParams({ token }));
        if (result.ok && result.location) {
          window.location.assign(result.location);
          return;
        }
        setMessage(
          result.ok
            ? successStatus(result.message || "email confirmed")
            : errorStatus(result.message),
        );
      } catch {
        setMessage(errorStatus("couldn't confirm this email link"));
      }
    })();
  });

  return (
    <>
      <h1>confirm email</h1>
      <Status message={message()} />
    </>
  );
}
