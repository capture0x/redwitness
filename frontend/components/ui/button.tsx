import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const button = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-xl text-[13px] font-medium transition-colors duration-150 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-400 disabled:pointer-events-none disabled:opacity-40 active:scale-[.98]",
  {
    variants: {
      variant: {
        default: "bg-indigo-700 text-snow shadow-sm hover:bg-indigo-600",
        secondary: "glass text-slate-100 hover:border-white/[0.16]",
        ghost: "text-slate-300 hover:bg-white/[0.07] hover:text-white",
        danger: "bg-rose-700 text-snow hover:bg-rose-600",
        outline: "border border-white/[0.12] text-slate-200 hover:border-indigo-400/50 hover:bg-indigo-500/10",
      },
      size: { default: "min-h-10 px-4 py-2", sm: "min-h-9 px-3 py-1.5 text-xs", lg: "min-h-11 px-6 py-2 text-sm", icon: "h-10 w-10 shrink-0" },
    },
    defaultVariants: { variant: "default", size: "default" },
  },
);
export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof button> {}
export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(({ className, variant, size, ...p }, ref) => (
  <button ref={ref} className={cn(button({ variant, size }), className)} {...p} />
));
Button.displayName = "Button";
