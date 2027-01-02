import { SessionProvider } from "./Session.tsx";
import SignOut from "./SignOut.tsx";

export default function ManagePage() {
  return (
    <SessionProvider>
      <h1>manage account</h1>
      <SignOut />
    </SessionProvider>
  );
}
