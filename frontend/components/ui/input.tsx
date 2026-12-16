import * as React from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { InfoTip } from "./help";

const field = "min-w-0 w-full rounded-xl border border-slate-400/80 bg-white/[0.025] px-3.5 py-2.5 text-base sm:text-sm text-slate-100 placeholder:text-slate-400 transition-colors focus:border-indigo-400 focus:outline-none focus:ring-2 focus:ring-indigo-400/30 aria-invalid:border-rose-400 disabled:cursor-not-allowed disabled:opacity-60";
export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(({ className, ...p }, ref) => <input ref={ref} className={cn(field, className)} {...p} />);
Input.displayName = "Input";
export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(({ className, ...p }, ref) => <textarea ref={ref} className={cn(field, "resize-y", className)} {...p} />);
Textarea.displayName = "Textarea";
// `empty`: text shown in a disabled select when it has no options, so an empty list does not look like a broken control.
export const NativeSelect = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement> & { empty?: string }>(({ className, children, empty, ...p }, ref) => {
  const none = empty !== undefined && React.Children.toArray(children).length === 0;
  return (
    <div className="relative">
      <select ref={ref} className={cn(field, "appearance-none pr-10 [&>option]:bg-panel [&>option]:text-slate-100", none && "cursor-not-allowed text-slate-400", className)} {...p} {...(none ? { disabled: true, value: "" } : {})}>{none ? <option value="">{empty}</option> : children}</select>
      <ChevronDown className="pointer-events-none absolute right-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" />
    </div>
  );
});
NativeSelect.displayName = "NativeSelect";
export const Label = ({ className, help, children, ...p }: React.LabelHTMLAttributes<HTMLLabelElement> & { help?: string }) => (
  <label className={cn("mb-1.5 text-[13px] font-medium text-slate-300", help ? "flex items-center gap-1.5" : "block", className)} {...p}>{children}{help && <InfoTip text={help} />}</label>
);
export const Hint = ({ className, ...p }: React.HTMLAttributes<HTMLParagraphElement>) => <p className={cn("mt-1.5 text-xs leading-5 text-slate-400", className)} {...p} />;
