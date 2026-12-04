import type { Metadata } from "next";
import { DeclareStatement, declareMetadata } from "@/components/DeclareStatement";

export const metadata: Metadata = declareMetadata;

/** `/publishers/declare` (typedstandards#188, phase T2 of TS-INDEX): what declaring
 *  makes public, how to declare, and withdrawing, in every build. */
export default function DeclarePage() {
  return <DeclareStatement />;
}
