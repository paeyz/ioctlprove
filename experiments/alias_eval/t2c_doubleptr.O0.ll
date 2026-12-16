; ModuleID = 'flow_compare/src/t2c_doubleptr.c'
source_filename = "flow_compare/src/t2c_doubleptr.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct._TREQ = type { [3 x %struct._TSET], i64 }
%struct._TSET = type { i32, [64 x i64] }
%struct._WDF_IO_QUEUE_CONFIG = type { ptr }
%struct._UNICODE_STRING = type { i16, i16, ptr }

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2CProcess(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca i32, align 4
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca ptr, align 8
  %7 = alloca i64, align 8
  %8 = alloca i32, align 4
  %9 = alloca i64, align 8
  %10 = alloca [64 x i64], align 16
  %11 = alloca ptr, align 8
  store ptr %0, ptr %4, align 8
  store ptr %1, ptr %5, align 8
  %12 = load ptr, ptr %4, align 8
  %13 = call i32 @WdfRequestRetrieveInputBuffer(ptr noundef %12, i64 noundef 1568, ptr noundef %6, ptr noundef %7)
  store i32 %13, ptr %8, align 4
  %14 = load i32, ptr %8, align 4
  %15 = icmp sge i32 %14, 0
  br i1 %15, label %18, label %16

16:                                               ; preds = %2
  %17 = load i32, ptr %8, align 4
  store i32 %17, ptr %3, align 4
  br label %53

18:                                               ; preds = %2
  store ptr %6, ptr %11, align 8
  %19 = load ptr, ptr %11, align 8
  %20 = load ptr, ptr %19, align 8
  %21 = getelementptr inbounds %struct._TREQ, ptr %20, i32 0, i32 0
  %22 = getelementptr inbounds [3 x %struct._TSET], ptr %21, i64 0, i64 0
  %23 = getelementptr inbounds %struct._TSET, ptr %22, i32 0, i32 0
  %24 = load i32, ptr %23, align 8
  %25 = icmp ugt i32 %24, 64
  br i1 %25, label %26, label %27

26:                                               ; preds = %18
  store i32 -1073741811, ptr %3, align 4
  br label %53

27:                                               ; preds = %18
  store i64 0, ptr %9, align 8
  br label %28

28:                                               ; preds = %49, %27
  %29 = load i64, ptr %9, align 8
  %30 = load ptr, ptr %11, align 8
  %31 = load ptr, ptr %30, align 8
  %32 = getelementptr inbounds %struct._TREQ, ptr %31, i32 0, i32 0
  %33 = getelementptr inbounds [3 x %struct._TSET], ptr %32, i64 0, i64 0
  %34 = getelementptr inbounds %struct._TSET, ptr %33, i32 0, i32 0
  %35 = load i32, ptr %34, align 8
  %36 = zext i32 %35 to i64
  %37 = icmp ult i64 %29, %36
  br i1 %37, label %38, label %52

38:                                               ; preds = %28
  %39 = load ptr, ptr %11, align 8
  %40 = load ptr, ptr %39, align 8
  %41 = getelementptr inbounds %struct._TREQ, ptr %40, i32 0, i32 0
  %42 = getelementptr inbounds [3 x %struct._TSET], ptr %41, i64 0, i64 0
  %43 = getelementptr inbounds %struct._TSET, ptr %42, i32 0, i32 1
  %44 = load i64, ptr %9, align 8
  %45 = getelementptr inbounds [64 x i64], ptr %43, i64 0, i64 %44
  %46 = load i64, ptr %45, align 8
  %47 = load i64, ptr %9, align 8
  %48 = getelementptr inbounds [64 x i64], ptr %10, i64 0, i64 %47
  store i64 %46, ptr %48, align 8
  br label %49

49:                                               ; preds = %38
  %50 = load i64, ptr %9, align 8
  %51 = add i64 %50, 1
  store i64 %51, ptr %9, align 8
  br label %28, !llvm.loop !6

52:                                               ; preds = %28
  store i32 0, ptr %3, align 4
  br label %53

53:                                               ; preds = %52, %26, %16
  %54 = load i32, ptr %3, align 4
  ret i32 %54
}

declare i32 @WdfRequestRetrieveInputBuffer(ptr noundef, i64 noundef, ptr noundef, ptr noundef) #1

; Function Attrs: noinline nounwind optnone uwtable
define dso_local void @T2CHandler(ptr noundef %0, ptr noundef %1, i64 noundef %2, i64 noundef %3, i64 noundef %4) #0 {
  %6 = alloca ptr, align 8
  %7 = alloca ptr, align 8
  %8 = alloca i64, align 8
  %9 = alloca i64, align 8
  %10 = alloca i64, align 8
  %11 = alloca i32, align 4
  %12 = alloca i64, align 8
  store ptr %0, ptr %6, align 8
  store ptr %1, ptr %7, align 8
  store i64 %2, ptr %8, align 8
  store i64 %3, ptr %9, align 8
  store i64 %4, ptr %10, align 8
  store i64 0, ptr %12, align 8
  %13 = load i64, ptr %10, align 8
  switch i64 %13, label %17 [
    i64 2237440, label %14
  ]

14:                                               ; preds = %5
  %15 = load ptr, ptr %7, align 8
  %16 = call i32 @T2CProcess(ptr noundef %15, ptr noundef %12)
  store i32 %16, ptr %11, align 4
  br label %18

17:                                               ; preds = %5
  store i32 -1073741811, ptr %11, align 4
  br label %18

18:                                               ; preds = %17, %14
  ret void
}

; Function Attrs: noinline nounwind optnone uwtable
define dso_local i32 @T2CInit(ptr noundef %0, ptr noundef %1) #0 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca %struct._WDF_IO_QUEUE_CONFIG, align 8
  %6 = alloca i32, align 4
  %7 = alloca %struct._UNICODE_STRING, align 8
  %8 = alloca %struct._UNICODE_STRING, align 8
  store ptr %0, ptr %3, align 8
  store ptr %1, ptr %4, align 8
  %9 = load ptr, ptr %3, align 8
  %10 = call i32 @WdfDeviceInitAssignName(ptr noundef %9, ptr noundef %7)
  store i32 %10, ptr %6, align 4
  %11 = load ptr, ptr %4, align 8
  %12 = call i32 @WdfDeviceCreateSymbolicLink(ptr noundef %11, ptr noundef %8)
  store i32 %12, ptr %6, align 4
  %13 = getelementptr inbounds %struct._WDF_IO_QUEUE_CONFIG, ptr %5, i32 0, i32 0
  store ptr @T2CHandler, ptr %13, align 8
  %14 = load i32, ptr %6, align 4
  ret i32 %14
}

declare i32 @WdfDeviceInitAssignName(ptr noundef, ptr noundef) #1

declare i32 @WdfDeviceCreateSymbolicLink(ptr noundef, ptr noundef) #1

attributes #0 = { noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.module.flags = !{!0, !1, !2, !3, !4}
!llvm.ident = !{!5}

!0 = !{i32 1, !"wchar_size", i32 4}
!1 = !{i32 8, !"PIC Level", i32 2}
!2 = !{i32 7, !"PIE Level", i32 2}
!3 = !{i32 7, !"uwtable", i32 2}
!4 = !{i32 7, !"frame-pointer", i32 2}
!5 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!6 = distinct !{!6, !7}
!7 = !{!"llvm.loop.mustprogress"}
