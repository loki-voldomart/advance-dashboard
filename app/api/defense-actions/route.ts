import { type NextRequest, NextResponse } from "next/server"

export async function GET() {
  try {
    const actions = [
      {
        id: "1",
        action_type: "block_ip",
        action_status: "executed",
        executed_at: new Date(Date.now() - 300000).toISOString(),
        executed_by: "auto_defense",
        details: "IP 192.168.1.100 blocked due to DoS attack",
      },
      {
        id: "2",
        action_type: "investigate",
        action_status: "in_progress",
        executed_at: new Date(Date.now() - 600000).toISOString(),
        executed_by: "security_analyst",
        details: "Investigating suspicious port scan activity",
      },
    ]

    return NextResponse.json({ actions })
  } catch (error) {
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}

export async function POST(request: NextRequest) {
  try {
    const body = await request.json()
    const { threat_event_id, action_type, executed_by = "system" } = body

    console.log(`[v0] Defense action executed: ${action_type} by ${executed_by}`)

    // Create mock defense action response
    const actionData = {
      id: Date.now().toString(),
      threat_event_id,
      action_type,
      action_status: "executed",
      executed_at: new Date().toISOString(),
      executed_by,
      details: `${action_type} action executed successfully`,
    }

    return NextResponse.json({
      action: actionData,
      message: `${action_type} executed successfully`,
    })
  } catch (error) {
    return NextResponse.json({ error: "Internal server error" }, { status: 500 })
  }
}
