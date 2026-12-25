import * as React from "react"
import { Slot } from "@radix-ui/react-slot"
import { cva, type VariantProps } from "class-variance-authority"

import { cn } from "@/lib/utils"

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 whitespace-nowrap text-xs font-medium transition-all disabled:pointer-events-none disabled:opacity-50 [&_svg]:pointer-events-none [&_svg:not([class*='size-'])]:size-3.5 shrink-0 [&_svg]:shrink-0 outline-none focus-visible:ring-2 focus-visible:ring-[var(--ring)] focus-visible:ring-offset-1 focus-visible:ring-offset-[var(--background)] cursor-pointer rounded-[var(--radius-control)]",
  {
    variants: {
      variant: {
        default:
          "bg-[var(--primary)] text-[var(--primary-foreground)] border-[length:var(--border-width-control)] border-[var(--control-border)] shadow-[var(--shadow-button)] hover:opacity-92 active:translate-x-[var(--press-offset)] active:translate-y-[var(--press-offset)] active:shadow-none",
        secondary:
          "bg-[var(--surface-elevated)] text-[var(--foreground)] border-[length:var(--border-width-control)] border-[var(--control-border)] shadow-[var(--shadow-button)] hover:bg-[var(--surface-hover)] active:translate-x-[var(--press-offset)] active:translate-y-[var(--press-offset)] active:shadow-none",
        outline:
          "bg-transparent text-[var(--foreground)] border-[length:var(--border-width-control)] border-[var(--control-border)] shadow-[var(--shadow-button)] hover:bg-[var(--surface-hover)] active:translate-x-[var(--press-offset)] active:translate-y-[var(--press-offset)] active:shadow-none",
        ghost:
          "bg-transparent text-[var(--muted-foreground)] border border-transparent hover:bg-[var(--surface-hover)] hover:text-[var(--foreground)]",
        destructive:
          "bg-[var(--status-error-solid)] text-[var(--status-error-solid-fg)] border-[length:var(--border-width-control)] border-[var(--control-border)] shadow-[var(--shadow-button)] hover:opacity-92 active:translate-x-[var(--press-offset)] active:translate-y-[var(--press-offset)] active:shadow-none",
      },
      size: {
        default: "h-8 px-3 py-1.5",
        sm: "h-7 px-2.5 text-[11px]",
        lg: "h-9 px-4 text-sm",
        icon: "size-7",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
)

function Button({
  className,
  variant,
  size,
  asChild = false,
  ...props
}: React.ComponentProps<"button"> &
  VariantProps<typeof buttonVariants> & {
    asChild?: boolean
  }) {
  const Comp = asChild ? Slot : "button"

  return (
    <Comp
      data-slot="button"
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    />
  )
}

export { Button, buttonVariants }
