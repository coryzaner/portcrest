"use client";

import { useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useState } from "react";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "../ui/dialog";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "../ui/command";
import { Toaster } from "../ui/sonner";
import { TooltipProvider } from "../ui/tooltip";
import { visibleNav } from "./nav";

type Palette = {
  open: () => void;
};

function rankMatch(value: string, search: string): number {
  const hay = value.toLowerCase();
  const needle = search.trim().toLowerCase();
  if (!needle) return 1;
  if (hay === needle) return 1;
  if (hay.startsWith(needle)) return 0.9;
  if (hay.split(/\s+/).some((part) => part.startsWith(needle))) return 0.8;
  if (hay.includes(needle)) return 0.4;
  return 0;
}

const CommandContext = createContext<Palette>({ open: () => {} });
export function useCommand() { return useContext(CommandContext); }

export function Providers({ role, tenantId, endpoints, users, children }: {
  role: string;
  tenantId: string;
  endpoints: { id: string; hostname: string }[];
  users: { name: string; upn: string }[];
  children: React.ReactNode;
}) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <CommandContext.Provider value={{ open: () => setOpen(true) }}>
      <TooltipProvider delayDuration={300}>
        {children}
        <CommandPalette open={open} onOpenChange={setOpen} role={role} tenantId={tenantId} endpoints={endpoints} users={users} />
        <Toaster />
      </TooltipProvider>
    </CommandContext.Provider>
  );
}

function CommandPalette({ open, onOpenChange, role, tenantId, endpoints, users }: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  role: string;
  tenantId: string;
  endpoints: { id: string; hostname: string }[];
  users: { name: string; upn: string }[];
}) {
  const router = useRouter();
  function go(href: string) {
    onOpenChange(false);
    router.push(href);
  }
  const pages = visibleNav(role).flatMap((group) => group.items);
  const actions = role === "manager" || role === "auditor" || role === "requester" ? [] : [
    { href: "/policy/simulate", label: "Run Policy Simulator" },
    { href: "/review", label: "Start Access Review" },
    { href: `/api/v1/evidence/pack.pdf?tenant=${encodeURIComponent(tenantId)}`, label: "Export Evidence Pack" },
  ];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="p-0">
        <DialogTitle className="px-3 pt-3 text-sm font-semibold">Search the console</DialogTitle>
        <DialogDescription className="px-3 text-xs text-muted-foreground">Jump to a page, person, endpoint, or action.</DialogDescription>
        <Command filter={(value, search) => rankMatch(value, search)}>
          <CommandInput placeholder="Type a page, person, or endpoint" />
          <CommandList>
            <CommandEmpty>No matches.</CommandEmpty>
            <CommandGroup heading="Pages">
              {pages.map((item) => <CommandItem key={item.href} value={`${item.label} ${item.href}`} onSelect={() => go(item.href)}>{item.label}</CommandItem>)}
            </CommandGroup>
            <CommandGroup heading="People">
              {users.slice(0, 40).map((user) => <CommandItem key={user.upn} value={`${user.name} ${user.upn}`} onSelect={() => go(`/investigations?user=${encodeURIComponent(user.upn)}`)}>{user.name} · {user.upn}</CommandItem>)}
            </CommandGroup>
            <CommandGroup heading="Endpoints">
              {endpoints.slice(0, 40).map((endpoint) => <CommandItem key={endpoint.id} value={`${endpoint.hostname} ${endpoint.id}`} onSelect={() => go(`/endpoints?open=${encodeURIComponent(endpoint.id)}`)}>{endpoint.hostname}</CommandItem>)}
            </CommandGroup>
            {actions.length ? (
              <CommandGroup heading="Actions">
                {actions.map((action) => <CommandItem key={action.label} value={action.label} onSelect={() => go(action.href)}>{action.label}</CommandItem>)}
              </CommandGroup>
            ) : null}
          </CommandList>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
