export type MembershipRole =
  | "tenant_administrator"
  | "engagement_manager"
  | "assessor"
  | "reviewer"
  | "client_viewer";

export type MembershipStatus = "active" | "suspended" | "revoked";

export function wouldRemoveLastActiveAdministrator(input: {
  currentRole: string;
  currentStatus: string;
  nextRole: MembershipRole;
  nextStatus: MembershipStatus;
  otherActiveAdministratorCount: number;
}): boolean {
  const isActiveAdministrator =
    input.currentRole === "tenant_administrator" &&
    input.currentStatus === "active";
  const remainsActiveAdministrator =
    input.nextRole === "tenant_administrator" &&
    input.nextStatus === "active";
  return isActiveAdministrator &&
    !remainsActiveAdministrator &&
    input.otherActiveAdministratorCount < 1;
}
