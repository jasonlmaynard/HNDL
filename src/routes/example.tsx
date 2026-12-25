import { createFileRoute } from "@tanstack/react-router";
import { Shell } from "@/components/shell";
import { FleetReport } from "@/components/fleet-report";

export const Route = createFileRoute("/example")({
  component: ExamplePage,
});

function ExamplePage() {
  return (
    <Shell>
      <FleetReport />
    </Shell>
  );
}
