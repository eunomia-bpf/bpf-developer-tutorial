# Using eBPF to Trace MySQL Queries

MySQL is one of the most widely used relational database management systems in the world. Whether you are running a small application or a large-scale enterprise system, understanding the performance characteristics of your MySQL database can be crucial. In particular, knowing how long SQL queries take to execute and which queries are consuming the most time can help in diagnosing performance issues and optimizing your database for better efficiency.

This is where eBPF (Extended Berkeley Packet Filter) comes into play. eBPF is a powerful technology that allows you to write programs that can run in the Linux kernel, enabling you to trace, monitor, and analyze various aspects of system behavior, including the performance of applications like MySQL. In this blog, we'll explore how to use eBPF to trace MySQL queries, measure their execution time, and gain valuable insights into your database's performance.

> The complete source code: <https://github.com/eunomia-bpf/bpf-developer-tutorial/tree/main/src/40-mysql>

## Background: MySQL and eBPF

### MySQL

MySQL is a relational database management system (RDBMS) that uses Structured Query Language (SQL) to manage and query data. It is widely used for a variety of applications, from web applications to data warehousing. MySQL's performance can be critical to the overall performance of your application, especially when dealing with large datasets or complex queries.

### eBPF

eBPF is a technology that allows for the execution of custom programs in the Linux kernel without the need to modify the kernel source code or load kernel modules. Initially designed for network packet filtering, eBPF has evolved into a versatile tool for performance monitoring, security, and debugging. eBPF programs can be attached to various kernel and user-space events, making it possible to trace the execution of functions, system calls, and more.

Using eBPF, we can trace the execution of MySQL functions, such as `dispatch_command`, which is responsible for handling SQL queries. By tracing this function, we can capture the start and end times of query execution, measure the latency, and log the executed queries.

## Tracing MySQL Queries with eBPF

To trace MySQL queries using eBPF, we can write a script using `bpftrace`, a high-level tracing language for eBPF. Below is a script that traces the `dispatch_command` function in MySQL to log executed queries and measure their execution time:

```bt
#!/usr/bin/env bpftrace

// Trace the dispatch_command function in MySQL 8.0:
//   bool dispatch_command(THD *thd, const COM_DATA *com_data,
//                         enum enum_server_command command);
// The C++ (mangled) name is used so the probe lands only on the function
// entry and not also on the compiler-split "dispatch_command.cold" fragment.
uprobe:/usr/sbin/mysqld:_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command
/arg2 == 3/
{
    // COM_QUERY (3): a text SQL statement
    // Store the start time of the command execution in the map
    @start_times[tid] = nsecs;

    // com_data->com_query.query is the first field of COM_DATA,
    // so the SQL text is the pointer stored at arg1
    printf("MySQL command executed by PID %d: %s\n", pid, str(*(uint64 *)arg1));
}

uretprobe:/usr/sbin/mysqld:_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command
/@start_times[tid]/
{
    // Calculate the latency in milliseconds
    $delta = (nsecs - @start_times[tid]) / 1000000;

    // Print the latency
    printf("Latency: %u ms\n", $delta);

    // Delete the entry from the map to avoid memory leaks
    delete(@start_times[tid]);
}
```

### Explanation of the Script

1. **Tracing the `dispatch_command` Function**:
   - The script attaches an `uprobe` to the `dispatch_command` function in MySQL. This function is called whenever MySQL needs to execute a SQL query. `Uprobe` in kernel mode eBPF runtime may also cause relatively large performance overhead. In this case, you can also consider using user mode eBPF runtime, such as [bpftime](https://github.com/eunomia-bpf/bpftime).
   - The `uprobe` captures the start time of the function execution and logs the SQL query being executed.
   - In MySQL 8.0 the signature is `dispatch_command(THD *thd, const COM_DATA *com_data, enum enum_server_command command)`. The filter `/arg2 == 3/` keeps only `COM_QUERY` commands (text SQL statements), and the SQL text is the first field of `COM_DATA`, so the script reads it with `str(*(uint64 *)arg1)`.
   - `mysqld` is a C++ program, so the symbol in its dynamic symbol table is the mangled name `_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command`. Some builds also contain a compiler-split `dispatch_command.cold` fragment; a pattern such as `*dispatch_command*` would put a probe on that fragment too, which is not a function entry. You can list what your binary has with `sudo bpftrace -l 'uprobe:/usr/sbin/mysqld:*dispatch_command*'` or `nm -D /usr/sbin/mysqld | grep dispatch_command`.

2. **Calculating and Logging Latency**:
   - A corresponding `uretprobe` is attached to the `dispatch_command` function. The `uretprobe` triggers when the function returns, allowing us to calculate the total execution time (latency) of the query.
   - The latency is calculated in milliseconds and printed to the console.

3. **Managing State with Maps**:
   - The script uses a BPF map to store the start times of each query, keyed by the thread ID (`tid`). This allows us to match the start and end of each query execution.
   - After calculating the latency, the entry is removed from the map to avoid memory leaks.

## Running the Script

The script is in this directory as `dispatch_command.bt`; run it with `bpftrace`:

```bash
sudo bpftrace dispatch_command.bt
```

### Sample Output

Once the script is running, it will print information about each SQL query executed by MySQL, including the process ID, the query itself, and the latency:

```console
MySQL command executed by PID 1234: SELECT * FROM users WHERE id = 1;
Latency: 15 ms
MySQL command executed by PID 1234: UPDATE users SET name = 'Alice' WHERE id = 2;
Latency: 23 ms
MySQL command executed by PID 1234: INSERT INTO orders (user_id, product_id) VALUES (1, 10);
Latency: 42 ms
```

This output shows the SQL commands being executed and how long each one took, providing valuable insights into the performance of your MySQL queries.

## Did the Query Succeed or Time Out?

Latency alone does not say whether a statement worked. MySQL reports every error raised while a statement runs through `my_message_sql(uint error, const char *str, myf MyFlags)`; warnings take a different path. So the last error number seen between the entry and the return of `dispatch_command` is the statement's result: none means it succeeded, `3024` (`ER_QUERY_TIMEOUT`) means `max_execution_time` stopped it, and anything else is the error the client received. `query_status.bt` in this directory combines that with the latency:

```bt
#!/usr/bin/env bpftrace

// Report whether each MySQL 8.0 query succeeded, failed or hit
// max_execution_time, together with its latency.
//
//   bool dispatch_command(THD *thd, const COM_DATA *com_data,
//                         enum enum_server_command command);
//   void my_message_sql(uint error, const char *str, myf MyFlags);
//
// my_message_sql() runs for every error raised while a statement executes
// (warnings take another path), so the last error number seen between the
// entry and the return of dispatch_command() is the statement's result.

BEGIN
{
    printf("%-7s %-12s %8s  %s\n", "PID", "STATUS", "MS", "QUERY");
}

uprobe:/usr/sbin/mysqld:_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command
/arg2 == 3/
{
    // COM_QUERY (3)
    @start[tid] = nsecs;
    @query[tid] = str(*(uint64 *)arg1);
}

uprobe:/usr/sbin/mysqld:my_message_sql
/@start[tid]/
{
    @error[tid] = arg0;
}

uretprobe:/usr/sbin/mysqld:_Z16dispatch_commandP3THDPK8COM_DATA19enum_server_command
/@start[tid]/
{
    $ms = (nsecs - @start[tid]) / 1000000;
    $err = @error[tid];

    if ($err == 0) {
        printf("%-7d %-12s %8d  %s\n", pid, "OK", $ms, @query[tid]);
    } else if ($err == 3024) {
        // ER_QUERY_TIMEOUT: stopped by max_execution_time
        printf("%-7d %-12s %8d  %s\n", pid, "TIMEOUT", $ms, @query[tid]);
    } else {
        printf("%-7d ERROR %-6d %8d  %s\n", pid, $err, $ms, @query[tid]);
    }

    @status_count[$err == 0 ? "ok" : ($err == 3024 ? "timeout" : "error")] = count();

    delete(@start[tid]);
    delete(@query[tid]);
    delete(@error[tid]);
}

END
{
    clear(@start);
    clear(@query);
    clear(@error);
}
```

`@error[tid]` reads as `0` when no error was recorded for the thread, which is why `0` means success. The predicate `/@start[tid]/` on `my_message_sql` keeps errors raised outside a traced query, such as startup messages, out of the result. The `@status_count` map is printed when you stop the script and gives the totals per result.

Run it and issue a few statements from another terminal:

```bash
sudo bpftrace query_status.bt
```

```sql
SELECT 1;
SELECT * FROM mysql.nosuchtable;
SELECT /*+ MAX_EXECUTION_TIME(200) */ COUNT(*)
  FROM information_schema.columns a, information_schema.columns b, information_schema.columns c;
```

The client sees `OK`, `ERROR 1146 (42S02)` and `ERROR 3024 (HY000)`, and the script reports one line per statement (latencies depend on your machine):

```console
PID     STATUS             MS  QUERY
4321    OK                  0  SELECT 1
4321    ERROR 1146          0  SELECT * FROM mysql.nosuchtable
4321    TIMEOUT           200  SELECT /*+ MAX_EXECUTION_TIME(200) */ COUNT(*) FROM information
```

The query text is cut at 64 bytes, bpftrace's default string size; run with `BPFTRACE_STRLEN=200` to keep more of it (200 is the maximum in older bpftrace releases). A client-side timeout, where the application gives up and closes the connection while the server keeps working, is not an error on the server; to catch those, compare the latency column with the timeout your application uses.

## What Can We Learn from Tracing MySQL?

By tracing MySQL queries with eBPF, you can gain several insights:

- **Identify Slow Queries**: You can quickly identify which SQL queries are taking the longest to execute. This is critical for performance tuning and optimizing your database schema or indexing strategies.
- **Monitor Database Performance**: Regularly monitor the latency of queries to ensure that your MySQL database is performing optimally under different workloads.
- **Debugging and Troubleshooting**: When facing performance issues, this tracing method can help you pinpoint the exact queries causing delays, making it easier to troubleshoot and resolve issues.
- **Capacity Planning**: By understanding the latency of various queries, you can better plan for capacity, ensuring that your MySQL database can handle increased load or more complex queries.

## Conclusion

eBPF provides a powerful way to monitor and trace the performance of MySQL queries without making intrusive changes to your system. By using tools like `bpftrace`, you can gain real-time insights into how your database is performing, identify potential bottlenecks, and optimize your system for better performance.

If you're interested in learning more about eBPF and how it can be used to monitor and optimize other parts of your system, be sure to check out our [https://github.com/eunomia-bpf/bpf-developer-tutorial](https://github.com/eunomia-bpf/bpf-developer-tutorial) or visit our [https://eunomia.dev/tutorials/](https://eunomia.dev/tutorials/) for more examples and complete tutorials.
