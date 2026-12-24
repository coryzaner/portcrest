"use client";

import type { ColumnDef } from "@tanstack/react-table";
import { useMemo } from "react";
import { Badge } from "../ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../ui/tabs";
import { OpsTable } from "./ops-table";

export type DirectoryGroup = { id: string; name: string; description: string; source: string; members: number };
export type DirectoryPerson = { id: string; name: string; upn: string; manager: string; risk: string };
export type IntuneComputer = { id: string; name: string; os: string; user: string; compliance: string };

export function DirectoryBoard({ groups, people, computers }: { groups: DirectoryGroup[]; people: DirectoryPerson[]; computers: IntuneComputer[] }) {
  const groupColumns = useMemo<ColumnDef<DirectoryGroup, unknown>[]>(() => [
    { accessorKey: "name", header: "Group", cell: ({ row }) => <span>{row.original.name}<span className="note block">{row.original.description}</span></span> },
    { accessorKey: "source", header: "Source", cell: ({ row }) => <Badge variant={row.original.source === "Active Directory" ? "secondary" : "default"}>{row.original.source}</Badge> },
    { accessorKey: "members", header: "Members" },
  ], []);
  const personColumns = useMemo<ColumnDef<DirectoryPerson, unknown>[]>(() => [
    { accessorKey: "name", header: "Person", cell: ({ row }) => <span>{row.original.name}<span className="note block">{row.original.upn}</span></span> },
    { accessorKey: "manager", header: "Manager" },
    { accessorKey: "risk", header: "Risk" },
  ], []);
  const computerColumns = useMemo<ColumnDef<IntuneComputer, unknown>[]>(() => [
    { accessorKey: "name", header: "Computer", cell: ({ row }) => <span>{row.original.name}<span className="note block">{row.original.os} · {row.original.user}</span></span> },
    { accessorKey: "compliance", header: "State" },
  ], []);
  return (
    <Tabs defaultValue="groups">
      <TabsList>
        <TabsTrigger value="groups">Groups</TabsTrigger>
        <TabsTrigger value="people">People</TabsTrigger>
        <TabsTrigger value="intune">Intune computers</TabsTrigger>
      </TabsList>
      <TabsContent value="groups"><OpsTable data={groups} columns={groupColumns} getRowId={(row) => row.id} search={(row) => `${row.name} ${row.description} ${row.source}`} facets={[{ id: "source", label: "Source", options: [{ value: "Entra", label: "Entra" }, { value: "Active Directory", label: "Active Directory" }], value: (row) => row.source }]} emptyTitle="No groups" emptyBody="No security groups were returned." /></TabsContent>
      <TabsContent value="people"><OpsTable data={people} columns={personColumns} getRowId={(row) => row.id} search={(row) => `${row.name} ${row.upn} ${row.risk}`} facets={[{ id: "risk", label: "Risk", options: [...new Set(people.map((row) => row.risk))].map((value) => ({ value, label: value })), value: (row) => row.risk }]} emptyTitle="No people" emptyBody="No people were returned." pageSize={12} /></TabsContent>
      <TabsContent value="intune"><OpsTable data={computers} columns={computerColumns} getRowId={(row) => row.id} search={(row) => `${row.name} ${row.user} ${row.compliance}`} emptyTitle="No managed computers" emptyBody="No managed computers were returned." /></TabsContent>
    </Tabs>
  );
}
