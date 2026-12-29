export interface StatusMessage {
  kind: "error" | "success" | "progress";
  text: string;
}

export const errorStatus = (text: string): StatusMessage => ({ kind: "error", text });
export const successStatus = (text: string): StatusMessage => ({ kind: "success", text });
export const progressStatus = (text: string): StatusMessage => ({ kind: "progress", text });

export default function Status(props: { message: StatusMessage | undefined }) {
  return (
    <p role="status" class={props.message && `status-${props.message.kind}`}>
      {props.message?.text}
    </p>
  );
}
