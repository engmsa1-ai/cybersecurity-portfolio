export type TenantRole =
  | "tenant_administrator"
  | "engagement_manager"
  | "assessor"
  | "reviewer"
  | "client_viewer";

export type AssignmentRole = "engagement_manager" | "assessor" | "reviewer" | "client_viewer";

export interface AssignmentActor {
  role: TenantRole | string;
}

export function canManageAssignments(actor: AssignmentActor): boolean {
  return actor.role === "tenant_administrator" || actor.role === "engagement_manager";
}

export function canGrantAssignmentRole(actor: AssignmentActor, targetRole: AssignmentRole): boolean {
  if (actor.role === "tenant_administrator") return true;
  return actor.role === "engagement_manager" &&
    (targetRole === "assessor" || targetRole === "client_viewer");
}
