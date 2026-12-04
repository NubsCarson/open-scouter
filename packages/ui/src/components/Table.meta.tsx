import type { ComponentMeta } from "vibestack/stories";
import type { TableProps } from "./Table.tsx";

export const meta: ComponentMeta<TableProps> = {
  args: {
    children: (
      <tbody>
        <tr>
          <td>Finalized</td>
        </tr>
      </tbody>
    ),
  },
};
