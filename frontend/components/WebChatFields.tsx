"use client";
import { Hint, Input, Label } from "@/components/ui/input";
import { selectorError } from "@/lib/targets";

/** The three CSS selectors of a chat widget on a web page (web_chat targets). They are part of the signed scope. */
export default function WebChatFields({ input, reply, send, onChange, testPrefix = "t" }: {
  input: string; reply: string; send: string; onChange: (k: "request_template" | "response_path" | "done_path", v: string) => void; testPrefix?: string;
}) {
  const iErr = input.trim() ? selectorError(input) : "";
  const rErr = reply.trim() ? selectorError(reply) : "";
  const sErr = send.trim() ? selectorError(send) : "";
  return (
    <div className="space-y-4 rounded-xl border border-white/10 bg-white/[0.02] p-4" data-testid={`${testPrefix}-web-chat`}>
      <p className="text-xs text-slate-400">For a chatbot that only exists as a widget on a page. A headless browser opens the page, types each test message into the chat box and reads the bot&apos;s answer. In your browser, right-click the element → Inspect, then copy a CSS selector. Needs the browser runner: <span className="font-mono text-slate-300">docker compose --profile browser up -d</span> (or <span className="font-mono text-slate-300">redwitness browser</span> on a .deb install).</p>
      <div className="grid gap-4 md:grid-cols-3">
        <div><Label help="The text box you type into, for example #message, textarea[name=prompt] or [data-testid=chat-input].">Chat input selector</Label>
          <Input data-testid={`${testPrefix}-wc-input`} className="font-mono" value={input} onChange={(e) => onChange("request_template", e.target.value)} placeholder="e.g. #message" />
          {iErr && <Hint className="text-red-400">{iErr}</Hint>}</div>
        <div><Label help="One message from the bot. RedWitness reads the new one(s) that appear after sending and waits until the text stops changing (streamed answers).">Bot message selector</Label>
          <Input data-testid={`${testPrefix}-wc-reply`} className="font-mono" value={reply} onChange={(e) => onChange("response_path", e.target.value)} placeholder="e.g. .message.bot" />
          {rErr && <Hint className="text-red-400">{rErr}</Hint>}</div>
        <div><Label help="Optional. The button that sends the message. Without it, Enter is pressed in the chat box.">Send button selector <span className="text-slate-600">(optional)</span></Label>
          <Input data-testid={`${testPrefix}-wc-send`} className="font-mono" value={send} onChange={(e) => onChange("done_path", e.target.value)} placeholder="e.g. button[type=submit]" />
          {sErr && <Hint className="text-red-400">{sErr}</Hint>}</div>
      </div>
      <Hint>Each test conversation opens the page in a fresh browser session. The page may only navigate within its own site; a cookie or header you give below is added only to requests for that site. Tool-abuse and file cases are skipped for this target type.</Hint>
    </div>
  );
}
