import * as React from "react";
import { cn } from "@/lib/utils";

export const Card = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(({ className, ...p }, ref) => (
  <div ref={ref} className={cn("glass rounded-2xl min-w-0", className)} {...p} />
));
Card.displayName = "Card";
// A header of a text block and one icon stays on one line: the text wraps, the icon keeps its place at the top right.
export const CardHeader = ({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) => <div className={cn("flex flex-wrap items-start justify-between gap-3 px-[clamp(1rem,3vw,1.5rem)] pt-[clamp(1rem,3vw,1.5rem)] [&:has(>div:first-child+svg:last-child)]:flex-nowrap [&>svg]:shrink-0", className)} {...p} />;
export const CardTitle = ({ className, ...p }: React.HTMLAttributes<HTMLHeadingElement>) => <h3 className={cn("text-base leading-snug [overflow-wrap:anywhere] font-semibold tracking-tight text-white", className)} {...p} />;
export const CardDescription = ({ className, ...p }: React.HTMLAttributes<HTMLParagraphElement>) => <p className={cn("mt-1 text-[13px] leading-5 text-slate-400 [overflow-wrap:anywhere]", className)} {...p} />;
export const CardContent = ({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) => <div className={cn("p-[clamp(1rem,3vw,1.5rem)]", className)} {...p} />;
