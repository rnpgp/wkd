/**
 * Minimal D1-shaped interfaces and a driver seam. Everything above this file
 * is storage-agnostic; everything below is D1-or-SQLite mechanics.
 */
export interface D1BoundStatement {
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  run(): Promise<unknown>;
}

export interface D1PreparedStatement {
  bind(...params: unknown[]): D1BoundStatement;
}

export interface D1DatabaseLike {
  prepare(sql: string): D1PreparedStatement;
  exec(sql: string): Promise<unknown>;
  batch?(statements: D1BoundStatement[]): Promise<unknown>;
}

export interface SqlStatement {
  sql: string;
  params: unknown[];
}

export interface SqlDriver {
  exec(sql: string): Promise<void>;
  run(sql: string, params: unknown[]): Promise<void>;
  all<T>(sql: string, params: unknown[]): Promise<T[]>;
  get<T>(sql: string, params: unknown[]): Promise<T | undefined>;
  batch(statements: SqlStatement[]): Promise<void>;
}

export function normalizeParams(params: unknown[]): unknown[] {
  return params.map((value) => (value === undefined ? null : value));
}

export class D1Driver implements SqlDriver {
  constructor(private readonly db: D1DatabaseLike) {}

  async exec(sql: string): Promise<void> {
    await this.db.exec(sql);
  }

  async run(sql: string, params: unknown[] = []): Promise<void> {
    await this.db.prepare(sql).bind(...normalizeParams(params)).run();
  }

  async all<T>(sql: string, params: unknown[] = []): Promise<T[]> {
    const result = await this.db.prepare(sql).bind(...normalizeParams(params)).all<T>();
    return result.results ?? [];
  }

  async get<T>(sql: string, params: unknown[] = []): Promise<T | undefined> {
    const row = await this.db.prepare(sql).bind(...normalizeParams(params)).first<T>();
    return row ?? undefined;
  }

  async batch(statements: SqlStatement[]): Promise<void> {
    if (statements.length === 0) return;
    if (this.db.batch !== undefined) {
      const prepared = statements.map((statement) =>
        this.db.prepare(statement.sql).bind(...normalizeParams(statement.params)),
      );
      await this.db.batch(prepared);
      return;
    }
    await this.exec("BEGIN");
    try {
      for (const statement of statements) {
        await this.run(statement.sql, statement.params);
      }
      await this.exec("COMMIT");
    } catch (cause) {
      await this.exec("ROLLBACK");
      throw cause;
    }
  }
}
