export default function ChooseSignIn() {
  const state = new URLSearchParams(window.location.search).get("state") ?? "";
  const fit = { width: "fit-content" };

  return (
    <div style={{ display: "flex", "flex-direction": "column" }}>
      <form action="/login/choice/goog" method="post">
        <input type="hidden" name="state" value={state} />
        <label style={fit}>
          <button type="submit">sign in with goog</button>
        </label>
      </form>
      <label style={fit}>
        <button>sign in with passkey</button>
      </label>
      <label style={fit}>
        <button>sign in with email OTP</button>
      </label>
    </div>
  );
}
