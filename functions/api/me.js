/**
 * Who is signed in, for the Fovera Suite's top bar and menu.
 * The middleware has already verified the token and put the answer in context.data,
 * so this only reports it. owner / access come from the suite's access grid.
 */
export async function onRequestGet({ data }) {
  const grid = (data && data.grid) || { owner: false, portals: null };
  return new Response(JSON.stringify({
    signedIn: true,
    email: (data && data.email) || null,
    roleLabel: grid.owner ? 'Owner' : 'Team member',
    owner: grid.owner,
    access: grid.portals,
  }), { headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
}
